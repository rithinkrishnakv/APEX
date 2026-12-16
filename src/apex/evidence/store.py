"""Sanitized, reproducible evidence artifact creation."""

from __future__ import annotations

import hashlib
import json
import shlex
from pathlib import Path
from typing import Any

from apex.models.core import MutationRecord, NormalizedResponse, PreparedRequest
from apex.models.findings import Finding
from apex.util.fs import safe_name
from apex.util.redact import redact_headers, redact_json, redact_text, redact_url


def _response_text(response: NormalizedResponse) -> str:
    headers = redact_headers(response.headers)
    body: str
    if response.json_body is not None:
        body = json.dumps(redact_json(response.json_body), indent=2, sort_keys=True)
    else:
        body = redact_text(response.text)
    return "\n".join([f"HTTP {response.status}", *[f"{k}: {v}" for k, v in headers.items()], "", body])


def _curl_reproduction(test_request: PreparedRequest) -> str:
    header_lines = [f"-H {shlex.quote(f'{key}: {value}')}"
                    for key, value in redact_headers(test_request.headers).items()]
    parts = [f"curl -i -X {test_request.method} {shlex.quote(redact_url(test_request.url))}",
             *header_lines]
    if test_request.json_body is not None:
        # The body is part of the experiment (a GraphQL query document,
        # a workflow transition); without it the reproduction cannot
        # replay what was actually sent. Redacted like every artifact.
        body = json.dumps(redact_json(test_request.json_body), sort_keys=True)
        parts.append("-H 'Content-Type: application/json'")
        parts.append(f"--data {shlex.quote(body)}")
    command = " \\\n  ".join(parts)
    return (
        "# Header values are intentionally redacted. Substitute only credentials you are authorized to use.\n"
        f"{command}\n"
    )


def _request_text(request: PreparedRequest) -> str:
    lines = [f"{request.method} {redact_url(request.url)}"]
    lines.extend(f"{key}: {value}" for key, value in redact_headers(request.headers).items())
    if request.params:
        lines.append("Query: " + json.dumps(request.params, sort_keys=True))
    if request.json_body is not None:
        lines.append(json.dumps(redact_json(request.json_body), indent=2, sort_keys=True))
    return "\n".join(lines) + "\n"


class EvidenceStore:
    def __init__(self, output_dir: str | Path) -> None:
        self.root = Path(output_dir)
        self.root.mkdir(parents=True, exist_ok=True)

    def write(
        self,
        finding: Finding,
        original_request: PreparedRequest,
        test_request: PreparedRequest,
        original_response: NormalizedResponse,
        test_response: NormalizedResponse,
        mutations: list[MutationRecord],
        extra: dict[str, Any] | None = None,
    ) -> Path:
        folder = self.root / safe_name(finding.finding_id)
        folder.mkdir(parents=True, exist_ok=True)
        metadata = finding.model_dump(mode="json")
        metadata["mutations"] = [m.model_dump(mode="json") for m in mutations]
        metadata["extra"] = redact_json(extra or {})
        metadata["schema_version"] = 1
        (folder / "metadata.json").write_text(json.dumps(metadata, indent=2, sort_keys=True), encoding="utf-8")
        (folder / "request-original.txt").write_text(_request_text(original_request), encoding="utf-8")
        (folder / "request-test.txt").write_text(_request_text(test_request), encoding="utf-8")
        (folder / "response-original.txt").write_text(_response_text(original_response), encoding="utf-8")
        (folder / "response-test.txt").write_text(_response_text(test_response), encoding="utf-8")
        (folder / "reproduction.md").write_text(_curl_reproduction(test_request), encoding="utf-8")
        manifest = {
            name: hashlib.sha256((folder / name).read_bytes()).hexdigest()
            for name in sorted(p.name for p in folder.iterdir() if p.is_file())
        }
        (folder / "manifest.json").write_text(
            json.dumps({"schema_version": 1, "sha256": manifest}, indent=2, sort_keys=True),
            encoding="utf-8")
        return folder
