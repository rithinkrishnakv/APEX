"""V5 unit tests: declarative authorization invariants."""

import json

import pytest

from apex.invariants.engine import InvariantStatus, evaluate_invariants
from apex.invariants.rules import (
    DEFAULT_INVARIANT_RULES,
    InvariantRule,
    load_invariant_rules,
)
from apex.models.findings import Finding, FindingState, FindingType
from apex.storage.database import ScanDatabase


def _finding(
    finding_id: str,
    finding_type: FindingType,
    state: FindingState,
    endpoint: str = "/api/orders/{order_id}",
    sensitive: list[str] | None = None,
) -> Finding:
    return Finding(
        finding_id=finding_id,
        type=finding_type,
        state=state,
        endpoint=endpoint,
        method="GET",
        resource_kind="order",
        resource_value="1",
        owner_session="a",
        test_session="b",
        sensitive_fields=list(sensitive or []),
        reason="test evidence",
    )


def test_default_rules_cover_all_finding_types():
    names = {rule.name for rule in DEFAULT_INVARIANT_RULES}
    assert names == {"owner-only-read", "role-ceiling", "tenant-containment", "owner-only-write", "credential-integrity"}
    covered = {t for rule in DEFAULT_INVARIANT_RULES for t in rule.finding_types}
    assert covered == set(FindingType)
    assert all(rule.minimum_state == FindingState.LIKELY for rule in DEFAULT_INVARIANT_RULES)


def test_each_finding_type_violates_exactly_its_rule():
    findings = [
        _finding("FINDING-0001", FindingType.BOLA, FindingState.CONFIRMED, sensitive=["email"]),
        _finding("FINDING-0002", FindingType.BFLA, FindingState.CONFIRMED, sensitive=["email"]),
        _finding("FINDING-0003", FindingType.ROLE_BOUNDARY, FindingState.LIKELY),
        _finding("FINDING-0004", FindingType.TENANT_ISOLATION, FindingState.CONFIRMED),
        _finding("FINDING-0005", FindingType.WORKFLOW_MUTATION, FindingState.CONFIRMED),
        _finding("FINDING-0006", FindingType.BOPLA, FindingState.CONFIRMED),
        _finding("FINDING-0007", FindingType.TOKEN_CONFUSION, FindingState.CONFIRMED),
    ]
    report = evaluate_invariants(findings)
    assert len(report.violated) == 5
    by_rule = {e.rule.name: e for e in report.evaluations}
    assert [v.finding_id for v in by_rule["owner-only-read"].violations] == ["FINDING-0001"]
    assert [v.finding_id for v in by_rule["role-ceiling"].violations] == [
        "FINDING-0002",
        "FINDING-0003",
    ]
    assert [v.finding_id for v in by_rule["tenant-containment"].violations] == ["FINDING-0004"]
    assert [v.finding_id for v in by_rule["owner-only-write"].violations] == ["FINDING-0005", "FINDING-0006"]
    assert [v.finding_id for v in by_rule["credential-integrity"].violations] == ["FINDING-0007"]
    assert report.holds == []
    assert report.inconclusive == []


def test_no_findings_holds_with_not_exercised_note():
    report = evaluate_invariants([])
    assert len(report.evaluations) == 5
    assert report.violated == []
    assert report.inconclusive == []
    assert len(report.holds) == 5
    assert all("not exercised" in " ".join(e.notes) for e in report.evaluations)


def test_unproven_finding_is_inconclusive_not_a_violation():
    findings = [_finding("FINDING-0001", FindingType.BOLA, FindingState.UNPROVEN)]
    report = evaluate_invariants(findings)
    by_rule = {e.rule.name: e for e in report.evaluations}
    owner = by_rule["owner-only-read"]
    assert owner.status == InvariantStatus.INCONCLUSIVE
    assert owner.violations == []
    assert owner.inconclusive_finding_ids == ["FINDING-0001"]
    assert len(report.holds) == 4


def test_minimum_state_threshold_is_respected():
    strict = InvariantRule(
        name="owner-only-read-strict",
        description="Only CONFIRMED evidence violates.",
        finding_types=[FindingType.BOLA],
        minimum_state=FindingState.CONFIRMED,
    )
    findings = [_finding("FINDING-0001", FindingType.BOLA, FindingState.LIKELY)]
    report = evaluate_invariants(findings, rules=[strict])
    assert report.evaluations[0].status == InvariantStatus.INCONCLUSIVE
    assert report.evaluations[0].violations == []


def test_false_positive_findings_never_violate():
    findings = [_finding("FINDING-0001", FindingType.BOLA, FindingState.FALSE_POSITIVE)]
    report = evaluate_invariants(findings)
    assert report.violated == []
    assert report.inconclusive == []
    assert len(report.holds) == 5


def test_sensitivity_gate_flags_violations_without_sensitive_fields():
    findings = [
        _finding("FINDING-0001", FindingType.BOLA, FindingState.CONFIRMED, sensitive=["email"]),
        _finding("FINDING-0002", FindingType.ROLE_BOUNDARY, FindingState.CONFIRMED),
        _finding("FINDING-0003", FindingType.WORKFLOW_MUTATION, FindingState.CONFIRMED),
    ]
    report = evaluate_invariants(findings)
    by_rule = {e.rule.name: e for e in report.evaluations}
    assert by_rule["owner-only-read"].violations[0].sensitivity_note is None
    assert by_rule["owner-only-read"].violations[0].sensitive_fields == ["email"]
    role_violation = by_rule["role-ceiling"].violations[0]
    assert role_violation.sensitive_fields == []
    assert role_violation.sensitivity_note is not None
    assert "no sensitive fields" in role_violation.sensitivity_note
    write_violation = by_rule["owner-only-write"].violations[0]
    assert write_violation.sensitivity_note is not None
    assert "changed state" in write_violation.sensitivity_note


def test_violation_summary_names_actor_owner_and_endpoint():
    findings = [_finding("FINDING-0001", FindingType.BOLA, FindingState.CONFIRMED)]
    report = evaluate_invariants(findings)
    violation = report.evaluations[0].violations[0]
    assert violation.test_session == "b"
    assert violation.owner_session == "a"
    assert violation.endpoint == "/api/orders/{order_id}"
    assert "session b accessed a's order=1" in violation.summary


def test_summary_lines_report_each_rule_state():
    findings = [
        _finding("FINDING-0001", FindingType.BOLA, FindingState.CONFIRMED),
        _finding("FINDING-0002", FindingType.TENANT_ISOLATION, FindingState.UNPROVEN),
    ]
    report = evaluate_invariants(findings)
    lines = report.summary_lines()
    assert lines[0] == "[VIOLATED] owner-only-read: 1 violation(s) — FINDING-0001"
    assert lines[1] == "[HOLDS] role-ceiling"
    assert lines[2] == "[INCONCLUSIVE] tenant-containment: 1 inconclusive finding(s) — FINDING-0002"
    assert lines[3] == "[HOLDS] owner-only-write"


def test_load_invariant_rules_from_json_file(tmp_path):
    path = tmp_path / "rules.json"
    path.write_text(
        json.dumps(
            [
                {
                    "name": "custom-owner-rule",
                    "description": "Custom owner-only expectation.",
                    "finding_types": ["BOLA", "TENANT_ISOLATION"],
                    "minimum_state": "CONFIRMED",
                }
            ]
        ),
        encoding="utf-8",
    )
    rules = load_invariant_rules(path)
    assert len(rules) == 1
    assert rules[0].name == "custom-owner-rule"
    assert rules[0].finding_types == [FindingType.BOLA, FindingType.TENANT_ISOLATION]
    assert rules[0].minimum_state == FindingState.CONFIRMED
    findings = [
        _finding("FINDING-0001", FindingType.BOLA, FindingState.LIKELY),
        _finding("FINDING-0002", FindingType.TENANT_ISOLATION, FindingState.CONFIRMED),
    ]
    report = evaluate_invariants(findings, rules=rules)
    assert [v.finding_id for v in report.evaluations[0].violations] == ["FINDING-0002"]
    assert report.evaluations[0].inconclusive_finding_ids == ["FINDING-0001"]


def test_load_invariant_rules_rejects_bad_files(tmp_path):
    missing = tmp_path / "missing.json"
    with pytest.raises(ValueError, match="cannot load invariant rules"):
        load_invariant_rules(missing)
    not_array = tmp_path / "not-array.json"
    not_array.write_text('{"name": "nope"}', encoding="utf-8")
    with pytest.raises(ValueError, match="must contain a JSON array"):
        load_invariant_rules(not_array)
    bad_type = tmp_path / "bad-type.json"
    bad_type.write_text(
        json.dumps([{"name": "x", "description": "y", "finding_types": ["NOT_A_TYPE"]}]),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="invalid invariant rules"):
        load_invariant_rules(bad_type)


def test_invariant_report_is_persisted_with_the_scan(tmp_path):
    db = ScanDatabase(tmp_path / "apex.db")
    try:
        scan_id = db.record_scan("http://127.0.0.1:5005", 3, 10)
        report = evaluate_invariants(
            [_finding("FINDING-0001", FindingType.BOLA, FindingState.CONFIRMED)]
        )
        db.record_invariant_report(scan_id, report)
        stored = db.list_invariant_reports(scan_id)
        assert len(stored) == 5
        by_rule = {e.rule.name: e for e in stored}
        assert by_rule["owner-only-read"].status == InvariantStatus.VIOLATED
        assert by_rule["role-ceiling"].status == InvariantStatus.HOLDS
    finally:
        db.close()
