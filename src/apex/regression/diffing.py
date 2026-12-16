"""Evidence baselines and authorization regression diffing (V10).

A baseline is a deterministic, secret-free fingerprint set of a scan's
findings. Fingerprints exclude volatile values (created-resource ids,
evidence paths, timestamps) so the same authorization failure matches
across runs, while type, endpoint, sessions, and the specific property
or transition keep distinct failures distinct. Diffing is pure
analysis: it sends no requests and reclassifies nothing.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, Field

from apex import __version__
from apex.models.findings import Finding, FindingState

_STATE_RANK = {FindingState.FALSE_POSITIVE: 0, FindingState.UNPROVEN: 1,
               FindingState.LIKELY: 2, FindingState.CONFIRMED: 3}


def finding_detail(finding: Finding) -> str:
    if finding.property.field:
        return f"property:{finding.property.field}:{finding.property.mode}"
    if finding.workflow.transition:
        return f"transition:{finding.workflow.transition}"
    if finding.token.experiment:
        return f"token:{finding.token.experiment}"
    if finding.protocol.operation:
        return f"protocol:{finding.protocol.protocol}:{finding.protocol.operation}"
    return ""


def fingerprint(finding: Finding) -> str:
    canonical = "|".join([
        finding.type.value, finding.method.upper(), finding.endpoint,
        finding.resource_kind, finding.owner_session, finding.test_session,
        finding_detail(finding),
    ])
    return hashlib.sha256(canonical.encode()).hexdigest()[:16]


class BaselineFinding(BaseModel):
    fingerprint: str
    type: str
    state: str
    endpoint: str
    method: str
    resource_kind: str
    owner_session: str
    test_session: str
    detail: str = ""

    def summary_line(self) -> str:
        return (f"[{self.state}] {self.type} {self.method} {self.endpoint} "
                f"owner={self.owner_session} actor={self.test_session} "
                f"fp={self.fingerprint}")


class Baseline(BaseModel):
    schema_version: int = 1
    tool_version: str = __version__
    target_host: str = ""
    scan_id: int | None = None
    findings: list[BaselineFinding] = Field(default_factory=list)


def build_baseline(findings: list[Finding], *, target: str = "",
                   scan_id: int | None = None) -> Baseline:
    records = [
        BaselineFinding(
            fingerprint=fingerprint(f), type=f.type.value, state=f.state.value,
            endpoint=f.endpoint, method=f.method.upper(),
            resource_kind=f.resource_kind, owner_session=f.owner_session,
            test_session=f.test_session, detail=finding_detail(f))
        for f in findings if f.state is not FindingState.FALSE_POSITIVE
    ]
    records.sort(key=lambda r: r.fingerprint)
    return Baseline(target_host=urlparse(target).hostname or "",
                    scan_id=scan_id, findings=records)


def baseline_from_payload(payload: Any) -> Baseline:
    """Accept a baseline file or a scan ``--format json`` summary."""
    if not isinstance(payload, dict):
        raise ValueError("baseline/scan JSON must be an object")
    if "findings" not in payload:
        raise ValueError("JSON carries no findings list")
    raw = payload["findings"]
    if not isinstance(raw, list):
        raise ValueError("findings must be a list")
    if raw and isinstance(raw[0], dict) and "fingerprint" in raw[0]:
        return Baseline.model_validate(payload)
    findings = [Finding.model_validate(item) for item in raw]
    return build_baseline(findings)


def load_baseline(path: str | Path) -> Baseline:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return baseline_from_payload(data)


def write_baseline(baseline: Baseline, path: str | Path) -> Path:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(baseline.model_dump(mode="json"), indent=2,
                              sort_keys=True) + "\n", encoding="utf-8")
    return out


class RegressionDiff(BaseModel):
    new: list[BaselineFinding] = Field(default_factory=list)
    resolved: list[BaselineFinding] = Field(default_factory=list)
    worsened: list[dict[str, str]] = Field(default_factory=list)
    improved: list[dict[str, str]] = Field(default_factory=list)
    unchanged: int = 0

    @property
    def has_regression(self) -> bool:
        return bool(self.worsened) or any(
            f.state in {"CONFIRMED", "LIKELY"} for f in self.new)

    def summary_lines(self) -> list[str]:
        lines = [f"new: {len(self.new)}", f"resolved: {len(self.resolved)}",
                 f"worsened: {len(self.worsened)}", f"improved: {len(self.improved)}",
                 f"unchanged: {self.unchanged}"]
        lines += [f"NEW {f.summary_line()}" for f in self.new]
        lines += [f"RESOLVED {f.summary_line()}" for f in self.resolved]
        lines += [f"WORSENED {w['fingerprint']} {w['from']} -> {w['to']}"
                  for w in self.worsened]
        lines += [f"IMPROVED {w['fingerprint']} {w['from']} -> {w['to']}"
                  for w in self.improved]
        return lines


def diff_baselines(old: Baseline, new: Baseline) -> RegressionDiff:
    old_by = {f.fingerprint: f for f in old.findings}
    new_by = {f.fingerprint: f for f in new.findings}
    diff = RegressionDiff(
        new=[new_by[k] for k in sorted(new_by.keys() - old_by.keys())],
        resolved=[old_by[k] for k in sorted(old_by.keys() - new_by.keys())],
    )
    for key in sorted(old_by.keys() & new_by.keys()):
        before, after = old_by[key], new_by[key]
        rank_before = _STATE_RANK[FindingState(before.state)]
        rank_after = _STATE_RANK[FindingState(after.state)]
        if rank_after > rank_before:
            diff.worsened.append({"fingerprint": key, "from": before.state,
                                  "to": after.state, "endpoint": after.endpoint,
                                  "type": after.type})
        elif rank_after < rank_before:
            diff.improved.append({"fingerprint": key, "from": before.state,
                                  "to": after.state, "endpoint": after.endpoint,
                                  "type": after.type})
        else:
            diff.unchanged += 1
    return diff
