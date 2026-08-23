"""End-to-end deterministic BOLA scan orchestration."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from apex.config.settings import ScanConfig
from apex.diff.compare import compare_responses
from apex.discovery.resources import extract_resources, known_resources
from apex.discovery.surface import discover_surface
from apex.evidence.store import EvidenceStore
from apex.http.client import BudgetExceeded, HttpClient
from apex.models.core import Endpoint, PreparedRequest, ResourceRef, SessionSpec
from apex.models.findings import Finding
from apex.mutation.engine import auth_context_mutation, fill_path
from apex.openapi.parser import parse_openapi
from apex.properties.ownership import analyze_ownership
from apex.safety.governor import is_allowed
from apex.storage.database import ScanDatabase
from apex.verification.bola import verify_bola


@dataclass
class ScanResult:
    endpoints: list[Endpoint] = field(default_factory=list)
    candidates: int = 0
    resources: list[ResourceRef] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    requests_made: int = 0
    warnings: list[str] = field(default_factory=list)


def load_openapi_file(path: str | Path) -> dict[str, Any]:
    """Load an OpenAPI JSON document with deliberately bounded input size."""
    import json

    spec_path = Path(path)
    if spec_path.stat().st_size > 10_000_000:
        raise ValueError("OpenAPI specification exceeds 10 MiB safety limit")
    data = json.loads(spec_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("OpenAPI specification must be a JSON object")
    version = str(data.get("openapi", ""))
    if not version.startswith("3."):
        raise ValueError("APEX V1 supports OpenAPI 3.x JSON specifications")
    return data


def _endpoint_resource_names(endpoint: Endpoint) -> set[str]:
    parts = [part.lower() for part in endpoint.path.split("/") if part and not part.startswith("{")]
    names: set[str] = set()
    if parts:
        last = parts[-1]
        names.add(last)
        if last.endswith("s"):
            names.add(last[:-1])
    for parameter in endpoint.path_parameters():
        name = parameter.name.lower().replace("_id", "").replace("id", "")
        if name:
            names.add(name)
    return names


def _resources_for_endpoint(resources: list[ResourceRef], endpoint: Endpoint) -> list[ResourceRef]:
    names = _endpoint_resource_names(endpoint)
    selected = [resource for resource in resources if resource.kind.lower() in names]
    # A bare ``id`` is only used when a single known resource exists; that is a
    # conservative fallback for imperfect specs, not broad string substitution.
    if not selected and len(resources) == 1:
        selected = resources
    return selected


def _request_for(session: SessionSpec, endpoint: Endpoint, resource: ResourceRef) -> PreparedRequest:
    path_values = {parameter.name: resource.value for parameter in endpoint.path_parameters()}
    path, _ = fill_path(endpoint.path, path_values)
    headers = dict(session.headers)
    if session.cookies:
        # Mirrors SessionManager.request_headers. Session cookies are a documented
        # session field (README session format) but were previously dropped here,
        # so any cookie-authenticated target would silently fail both requests.
        headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in session.cookies.items())
    return PreparedRequest(
        method=endpoint.method,
        url=session.base_url.rstrip("/") + path,
        headers=headers,
    )


class ApexEngine:
    """Run safe, reproducible cross-session authorization experiments."""

    def __init__(self, config: ScanConfig) -> None:
        self.config = config

    def scan(self, spec: dict[str, Any], sessions: list[SessionSpec]) -> ScanResult:
        if len(sessions) < 2:
            raise ValueError("at least two sessions are required for cross-session testing")
        session_a, session_b = sessions[0], sessions[1]
        if not session_a.base_url or not session_b.base_url:
            raise ValueError("sessions require base_url values")
        host_a, host_b = urlparse(session_a.base_url).hostname, urlparse(session_b.base_url).hostname
        if host_a != host_b:
            raise ValueError("cross-session testing requires sessions for the same target host")
        if not self.config.allowed_hosts:
            self.config.allowed_hosts = [host_a or ""]

        endpoints = parse_openapi(spec)
        candidates = [candidate for candidate in discover_surface(endpoints) if is_allowed(candidate.endpoint, self.config)]
        result = ScanResult(endpoints=endpoints, candidates=len(candidates))
        resources = known_resources(session_a.known_resources, session_a.name)
        result.resources.extend(resources)
        client = HttpClient(self.config)
        store = EvidenceStore(self.config.output_dir)
        finding_number = 0
        try:
            for candidate in candidates:
                endpoint = candidate.endpoint
                if endpoint.method != "GET" or not endpoint.path_parameters():
                    continue
                for resource in _resources_for_endpoint(resources, endpoint):
                    original_request = _request_for(session_a, endpoint, resource)
                    test_request = _request_for(session_b, endpoint, resource)
                    try:
                        original = client.request(
                            original_request.method, original_request.url, original_request.headers
                        )
                    except BudgetExceeded as exc:
                        result.warnings.append(str(exc))
                        return result
                    if original.json_body is not None:
                        discovered = extract_resources(
                            original.json_body, session_a.name, session_a.identity, "response"
                        )
                        for item in discovered:
                            if item.key() not in {known.key() for known in resources}:
                                resources.append(item)
                                result.resources.append(item)

                    test_responses = []
                    try:
                        for _ in range(self.config.repeats):
                            test_responses.append(
                                client.request(test_request.method, test_request.url, test_request.headers)
                            )
                    except BudgetExceeded as exc:
                        result.warnings.append(str(exc))
                        return result
                    test = test_responses[0]
                    diff = compare_responses(
                        original, test, set(self.config.dynamic_fields + self.config.ignored_fields),
                        self.config.sensitive_fields,
                    )
                    # Ownership evidence must be checked only against the resource's
                    # actual owner (session A). Passing the full session list would let
                    # a coincidental identity match on session B (the test session)
                    # satisfy `matches_session`, producing a CONFIRMED finding whose
                    # evidence never actually tied the object to A as the spec requires.
                    ownership = analyze_ownership(
                        original.json_body, self.config.identity_fields, [session_a]
                    )
                    state, reason = verify_bola(
                        original.status, [response.status for response in test_responses], ownership, diff
                    )
                    # Denied requests are deliberately not emitted as findings.
                    if state.value == "FALSE_POSITIVE":
                        continue
                    finding_number += 1
                    finding = Finding(
                        finding_id=f"FINDING-{finding_number:04d}", state=state,
                        endpoint=endpoint.path, method=endpoint.method,
                        resource_kind=resource.kind, resource_value=resource.value,
                        owner_session=session_a.name, test_session=session_b.name,
                        observed=f"Session {session_b.name} received HTTP {test.status}",
                        sensitive_fields=diff.shared_sensitive,
                        reproduction_success=sum(200 <= response.status < 300 for response in test_responses),
                        reproduction_total=len(test_responses), ownership=ownership, reason=reason,
                    )
                    mutations = [auth_context_mutation(session_a, session_b)]
                    finding.evidence_dir = str(Path(self.config.output_dir) / finding.finding_id)
                    evidence_dir = store.write(
                        finding, original_request, test_request, original, test, mutations,
                        {"comparison_notes": diff.notes, "candidate_reasons": candidate.reasons},
                    )
                    finding.evidence_dir = str(evidence_dir)
                    result.findings.append(finding)
        finally:
            result.requests_made = client.requests_made
            client.close()

        database = ScanDatabase(self.config.database_path)
        try:
            scan_id = database.record_scan(session_a.base_url, len(endpoints), result.requests_made)
            database.record_resources(scan_id, result.resources)
            database.record_findings(scan_id, result.findings)
        finally:
            database.close()
        return result
