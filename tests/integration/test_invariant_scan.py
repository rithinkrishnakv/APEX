"""V5 integration: invariant evaluation over a full fixture scan."""

import json
from pathlib import Path

from app import NOTES

from apex.config.settings import ScanConfig
from apex.engine import ApexEngine, load_openapi_file
from apex.invariants.engine import InvariantStatus
from apex.models.findings import FindingType

SPEC_PATH = Path(__file__).resolve().parents[2] / "examples" / "openapi.json"


def _config(tmp_path, **kwargs):
    kwargs.setdefault("output_dir", str(tmp_path / "evidence"))
    kwargs.setdefault("database_path", str(tmp_path / "apex.db"))
    kwargs.setdefault("rate_limit", 1000)
    kwargs.setdefault("max_requests", 1000)
    return ScanConfig(**kwargs)


def test_full_scan_violates_all_four_invariants(tmp_path, role_sessions):
    assert not NOTES
    result = ApexEngine(_config(tmp_path, mutation_enabled=True)).scan(
        load_openapi_file(SPEC_PATH), role_sessions
    )
    assert len(result.findings) == 26
    report = result.invariant_report
    assert report is not None
    assert len(report.violated) == 4
    assert [e.rule.name for e in report.holds] == ["credential-integrity"]
    assert report.inconclusive == []
    by_rule = {e.rule.name: e for e in report.evaluations}
    assert by_rule["owner-only-read"].status == InvariantStatus.VIOLATED
    assert len(by_rule["owner-only-read"].violations) == 2
    assert {
        (v.finding_type, v.endpoint) for v in by_rule["owner-only-read"].violations
    } == {
        ("BOLA", "/api/orders/{order_id}"),
        ("BOLA", "/api/tenants/{tenant_id}/users"),
    }
    assert len(by_rule["role-ceiling"].violations) == 4
    assert {v.finding_type for v in by_rule["role-ceiling"].violations} == {
        "BFLA",
        "ROLE_BOUNDARY",
    }
    # The role-boundary export findings share no sensitive fields: the
    # report must flag that instead of silently presenting them as a
    # confirmed leak of privileged content.
    export_violations = [
        v for v in by_rule["role-ceiling"].violations if v.finding_type == "ROLE_BOUNDARY"
    ]
    assert len(export_violations) == 2
    assert all(v.sensitivity_note for v in export_violations)
    assert len(by_rule["tenant-containment"].violations) == 4
    assert len(by_rule["owner-only-write"].violations) == 16
    assert all(
        v.finding_type in {"WORKFLOW_MUTATION", "BOPLA"}
        for v in by_rule["owner-only-write"].violations
    )
    assert not NOTES
    assert result.leftover_resources == []


def test_secure_only_spec_holds_every_rule(tmp_path, sessions):
    spec = {"openapi": "3.0.3", "paths": {
        "/api/secure/orders/{order_id}": {"get": {"parameters": [{"name": "order_id", "in": "path", "required": True, "schema": {"type": "string"}}], "responses": {"200": {"description": "ok"}}}},
    }}
    result = ApexEngine(_config(tmp_path)).scan(spec, sessions)
    assert result.findings == []
    report = result.invariant_report
    assert report is not None
    assert report.violated == []
    assert len(report.holds) == 5
    assert all("not exercised" in " ".join(e.notes) for e in report.evaluations)


def test_invariants_can_be_disabled(tmp_path, role_sessions):
    result = ApexEngine(_config(tmp_path, invariants_enabled=False)).scan(
        load_openapi_file(SPEC_PATH), role_sessions
    )
    assert result.invariant_report is None
    assert len(result.findings) == 10  # read-only passes only; mutation off


def test_custom_rules_file_replaces_built_in_rules(tmp_path, role_sessions):
    rules_path = tmp_path / "rules.json"
    rules_path.write_text(
        json.dumps(
            [
                {
                    "name": "owner-only-read",
                    "description": "Only the owner may read a resource.",
                    "finding_types": ["BOLA"],
                }
            ]
        ),
        encoding="utf-8",
    )
    result = ApexEngine(
        _config(tmp_path, invariant_rules_file=str(rules_path))
    ).scan(load_openapi_file(SPEC_PATH), role_sessions)
    report = result.invariant_report
    assert report is not None
    assert len(report.evaluations) == 1
    assert report.evaluations[0].rule.name == "owner-only-read"
    assert len(report.evaluations[0].violations) == 2
    assert all(
        f.type == FindingType.BOLA for f in result.findings
        if f.finding_id in {v.finding_id for v in report.evaluations[0].violations}
    )
