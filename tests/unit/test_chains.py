"""V6 unit tests: cross-finding attack-chain composition."""

import json

import pytest

from apex.chains.engine import ChainSeverity, compose_chains
from apex.chains.patterns import (
    DEFAULT_CHAIN_PATTERNS,
    ChainLink,
    ChainPattern,
    load_chain_patterns,
)
from apex.models.findings import (
    Finding,
    FindingState,
    FindingType,
    TenantEvidenceModel,
)
from apex.storage.database import ScanDatabase

TENANTS = {"a": "red", "b": "blue", "admin": "red"}


def _finding(
    finding_id: str,
    finding_type: FindingType,
    state: FindingState,
    endpoint: str = "/api/orders/{order_id}",
    owner: str = "a",
    actor: str = "b",
    kind: str = "order",
    value: str = "1",
    method: str = "GET",
    sensitive: list[str] | None = None,
    foreign_tenants: list[str] | None = None,
) -> Finding:
    return Finding(
        finding_id=finding_id,
        type=finding_type,
        state=state,
        endpoint=endpoint,
        method=method,
        resource_kind=kind,
        resource_value=value,
        owner_session=owner,
        test_session=actor,
        sensitive_fields=list(sensitive or []),
        tenant=TenantEvidenceModel(foreign_values=list(foreign_tenants or [])),
        reason="test evidence",
    )


def test_default_patterns_cover_the_three_links():
    names = {pattern.name for pattern in DEFAULT_CHAIN_PATTERNS}
    assert names == {
        "tenant-enumeration-to-object-access",
        "function-enumeration-to-object-access",
        "read-to-write-same-victim",
    }
    links = {link for pattern in DEFAULT_CHAIN_PATTERNS for link in pattern.links}
    assert links == set(ChainLink)
    assert all(len(pattern.sequence) == 2 for pattern in DEFAULT_CHAIN_PATTERNS)
    assert all(pattern.minimum_state == FindingState.LIKELY for pattern in DEFAULT_CHAIN_PATTERNS)


def test_tenant_enumeration_links_to_object_access():
    findings = [
        _finding(
            "FINDING-0003", FindingType.TENANT_ISOLATION, FindingState.CONFIRMED,
            endpoint="/api/tenants/{tenant_id}/users", kind="tenant", value="red",
            foreign_tenants=["red"],
        ),
        _finding("FINDING-0001", FindingType.BOLA, FindingState.CONFIRMED),
    ]
    report = compose_chains(findings, session_tenants=TENANTS)
    assert len(report.chains) == 1
    chain = report.chains[0]
    assert chain.pattern == "tenant-enumeration-to-object-access"
    assert chain.severity == ChainSeverity.HIGH
    assert [step.finding_id for step in chain.steps] == ["FINDING-0003", "FINDING-0001"]
    assert chain.actor_session == "b"
    assert "foreign tenant 'red'" in chain.steps[1].link
    assert "declared tenant" in chain.steps[1].link
    assert "CONFIRMED" in chain.severity_reason
    assert chain.caveat.startswith("A chain is composed from independently collected findings")


def test_tenant_enumeration_needs_the_tenant_link_evidence():
    # Step 1 names a tenant, but step 2's owner belongs to another one.
    findings = [
        _finding(
            "FINDING-0003", FindingType.TENANT_ISOLATION, FindingState.CONFIRMED,
            endpoint="/api/tenants/{tenant_id}/users", kind="tenant", value="red",
            foreign_tenants=["red"], owner="b", actor="a",
        ),
        _finding("FINDING-0001", FindingType.BOLA, FindingState.CONFIRMED, owner="b"),
    ]
    report = compose_chains(findings, session_tenants=TENANTS)
    assert report.chains == []
    assert any("no findings composed" in note for note in report.notes)


def test_tenant_enumeration_needs_session_tenant_metadata():
    findings = [
        _finding(
            "FINDING-0003", FindingType.TENANT_ISOLATION, FindingState.CONFIRMED,
            endpoint="/api/tenants/{tenant_id}/users", kind="tenant", value="red",
            foreign_tenants=["red"],
        ),
        _finding("FINDING-0001", FindingType.BOLA, FindingState.CONFIRMED),
    ]
    report = compose_chains(findings)
    assert report.chains == []
    assert any("tenant metadata" in note for note in report.notes)


def test_function_enumeration_links_to_object_access():
    findings = [
        _finding(
            "FINDING-0007", FindingType.BFLA, FindingState.CONFIRMED,
            endpoint="/api/admin/users", owner="admin", kind="function",
            value="/api/admin/users", sensitive=["email"],
        ),
        _finding(
            "FINDING-0009", FindingType.ROLE_BOUNDARY, FindingState.CONFIRMED,
            endpoint="/api/admin/export", owner="admin", kind="function",
            value="/api/admin/export",
        ),
        _finding("FINDING-0001", FindingType.BOLA, FindingState.CONFIRMED),
    ]
    report = compose_chains(findings, session_tenants=TENANTS)
    assert len(report.chains) == 2
    function_chains = [
        c for c in report.chains if c.pattern == "function-enumeration-to-object-access"
    ]
    assert len(function_chains) == 2
    assert {c.steps[0].finding_id for c in function_chains} == {"FINDING-0007", "FINDING-0009"}
    assert all(c.severity == ChainSeverity.HIGH for c in function_chains)
    bfla_chain = next(c for c in function_chains if c.steps[0].finding_id == "FINDING-0007")
    assert "email" in bfla_chain.steps[1].link
    assert "above the actor's role boundary" in bfla_chain.steps[1].link


def test_function_enumeration_requires_a_function_step():
    findings = [
        _finding(
            "FINDING-0007", FindingType.BFLA, FindingState.CONFIRMED,
            endpoint="/api/admin/users", owner="admin", kind="order", value="1",
        ),
        _finding("FINDING-0001", FindingType.BOLA, FindingState.CONFIRMED),
    ]
    report = compose_chains(findings, session_tenants=TENANTS)
    assert [
        c for c in report.chains if c.pattern == "function-enumeration-to-object-access"
    ] == []


def test_read_to_write_same_victim():
    findings = [
        _finding("FINDING-0001", FindingType.BOLA, FindingState.CONFIRMED),
        _finding(
            "FINDING-0011", FindingType.WORKFLOW_MUTATION, FindingState.CONFIRMED,
            endpoint="/api/notes/{note_id}", method="PATCH", kind="note", value="7",
        ),
    ]
    report = compose_chains(findings, session_tenants=TENANTS)
    assert len(report.chains) == 1
    chain = report.chains[0]
    assert chain.pattern == "read-to-write-same-victim"
    assert chain.severity == ChainSeverity.HIGH
    assert "same victim owner a" in chain.steps[1].link


def test_read_to_write_needs_the_same_victim():
    findings = [
        _finding("FINDING-0001", FindingType.BOLA, FindingState.CONFIRMED, owner="a"),
        _finding(
            "FINDING-0011", FindingType.WORKFLOW_MUTATION, FindingState.CONFIRMED,
            endpoint="/api/notes/{note_id}", method="PATCH", kind="note", value="7",
            owner="admin",
        ),
    ]
    report = compose_chains(findings, session_tenants=TENANTS)
    assert report.chains == []


def test_steps_must_share_one_actor():
    findings = [
        _finding(
            "FINDING-0007", FindingType.BFLA, FindingState.CONFIRMED,
            endpoint="/api/admin/users", owner="admin", actor="b", kind="function",
            value="/api/admin/users",
        ),
        _finding("FINDING-0001", FindingType.BOLA, FindingState.CONFIRMED, actor="a"),
    ]
    report = compose_chains(findings, session_tenants=TENANTS)
    assert report.chains == []


def test_unproven_findings_never_link():
    findings = [
        _finding(
            "FINDING-0007", FindingType.BFLA, FindingState.CONFIRMED,
            endpoint="/api/admin/users", owner="admin", kind="function",
            value="/api/admin/users",
        ),
        _finding("FINDING-0001", FindingType.BOLA, FindingState.UNPROVEN),
    ]
    report = compose_chains(findings, session_tenants=TENANTS)
    assert report.chains == []


def test_false_positive_findings_never_link():
    findings = [
        _finding(
            "FINDING-0007", FindingType.BFLA, FindingState.FALSE_POSITIVE,
            endpoint="/api/admin/users", owner="admin", kind="function",
            value="/api/admin/users",
        ),
        _finding("FINDING-0001", FindingType.BOLA, FindingState.CONFIRMED),
    ]
    report = compose_chains(findings, session_tenants=TENANTS)
    assert report.chains == []


def test_likely_step_drops_severity_to_medium():
    findings = [
        _finding(
            "FINDING-0007", FindingType.BFLA, FindingState.LIKELY,
            endpoint="/api/admin/users", owner="admin", kind="function",
            value="/api/admin/users",
        ),
        _finding("FINDING-0001", FindingType.BOLA, FindingState.CONFIRMED),
    ]
    report = compose_chains(findings, session_tenants=TENANTS)
    assert len(report.chains) == 1
    assert report.chains[0].severity == ChainSeverity.MEDIUM
    assert "weakest step is LIKELY" in report.chains[0].severity_reason


def test_non_escalating_pattern_caps_at_medium():
    mild = ChainPattern(
        name="same-victim-reads",
        description="Two reads against the same victim.",
        sequence=[[FindingType.BOLA], [FindingType.TENANT_ISOLATION]],
        links=[ChainLink.SAME_OWNER],
        escalates_privilege=False,
    )
    findings = [
        _finding("FINDING-0001", FindingType.BOLA, FindingState.CONFIRMED),
        _finding(
            "FINDING-0003", FindingType.TENANT_ISOLATION, FindingState.CONFIRMED,
            endpoint="/api/orders/{order_id}",
        ),
    ]
    report = compose_chains(findings, patterns=[mild], session_tenants=TENANTS)
    assert len(report.chains) == 1
    assert report.chains[0].severity == ChainSeverity.MEDIUM
    assert "does not cross a privilege boundary" in report.chains[0].severity_reason


def test_minimum_state_threshold_is_respected():
    strict = ChainPattern(
        name="strict-function-chain",
        description="Only CONFIRMED evidence links.",
        sequence=[[FindingType.BFLA], [FindingType.BOLA]],
        links=[ChainLink.FUNCTION_ENUMERATION],
        minimum_state=FindingState.CONFIRMED,
    )
    findings = [
        _finding(
            "FINDING-0007", FindingType.BFLA, FindingState.LIKELY,
            endpoint="/api/admin/users", owner="admin", kind="function",
            value="/api/admin/users",
        ),
        _finding("FINDING-0001", FindingType.BOLA, FindingState.CONFIRMED),
    ]
    report = compose_chains(findings, patterns=[strict], session_tenants=TENANTS)
    assert report.chains == []


def test_composition_is_deterministic_and_deduplicated():
    findings = [
        _finding(
            "FINDING-0007", FindingType.BFLA, FindingState.CONFIRMED,
            endpoint="/api/admin/users", owner="admin", kind="function",
            value="/api/admin/users",
        ),
        _finding("FINDING-0001", FindingType.BOLA, FindingState.CONFIRMED),
        _finding("FINDING-0002", FindingType.BOLA, FindingState.CONFIRMED, value="2"),
    ]
    first = compose_chains(findings, session_tenants=TENANTS)
    second = compose_chains(list(reversed(findings)), session_tenants=TENANTS)
    assert [c.chain_id for c in first.chains] == [c.chain_id for c in second.chains]
    assert [(c.steps[0].finding_id, c.steps[1].finding_id) for c in first.chains] == [
        ("FINDING-0007", "FINDING-0001"),
        ("FINDING-0007", "FINDING-0002"),
    ]
    assert len({c.chain_id for c in first.chains}) == len(first.chains)


def test_chain_summary_names_actor_steps_and_severity():
    findings = [
        _finding(
            "FINDING-0007", FindingType.BFLA, FindingState.CONFIRMED,
            endpoint="/api/admin/users", owner="admin", kind="function",
            value="/api/admin/users",
        ),
        _finding("FINDING-0001", FindingType.BOLA, FindingState.CONFIRMED),
    ]
    report = compose_chains(findings, session_tenants=TENANTS)
    chain = report.chains[0]
    assert chain.chain_id == "CHAIN-0001"
    assert "session b" in chain.summary
    assert "FINDING-0007" in chain.summary and "FINDING-0001" in chain.summary
    assert report.summary_lines() == [
        "[HIGH] function-enumeration-to-object-access: CHAIN-0001 "
        "(FINDING-0007 -> FINDING-0001)"
    ]
    assert chain.sensitive_fields == []


def test_sensitive_fields_union_across_steps():
    findings = [
        _finding(
            "FINDING-0007", FindingType.BFLA, FindingState.CONFIRMED,
            endpoint="/api/admin/users", owner="admin", kind="function",
            value="/api/admin/users", sensitive=["email"],
        ),
        _finding(
            "FINDING-0001", FindingType.BOLA, FindingState.CONFIRMED,
            sensitive=["email", "order_total"],
        ),
    ]
    report = compose_chains(findings, session_tenants=TENANTS)
    assert report.chains[0].sensitive_fields == ["email", "order_total"]


def test_load_chain_patterns_from_json_file(tmp_path):
    path = tmp_path / "patterns.json"
    path.write_text(
        json.dumps(
            [
                {
                    "name": "custom-chain",
                    "description": "Custom composition.",
                    "sequence": [["BFLA"], ["BOLA"]],
                    "links": ["function-enumeration"],
                    "minimum_state": "CONFIRMED",
                }
            ]
        ),
        encoding="utf-8",
    )
    patterns = load_chain_patterns(path)
    assert len(patterns) == 1
    assert patterns[0].name == "custom-chain"
    assert patterns[0].sequence == [[FindingType.BFLA], [FindingType.BOLA]]
    assert patterns[0].links == [ChainLink.FUNCTION_ENUMERATION]
    assert patterns[0].minimum_state == FindingState.CONFIRMED
    findings = [
        _finding(
            "FINDING-0007", FindingType.BFLA, FindingState.LIKELY,
            endpoint="/api/admin/users", owner="admin", kind="function",
            value="/api/admin/users",
        ),
        _finding("FINDING-0001", FindingType.BOLA, FindingState.CONFIRMED),
    ]
    report = compose_chains(findings, patterns=patterns, session_tenants=TENANTS)
    assert report.chains == []  # LIKELY first step is below the custom minimum


def test_load_chain_patterns_rejects_bad_files(tmp_path):
    missing = tmp_path / "missing.json"
    with pytest.raises(ValueError, match="cannot load chain patterns"):
        load_chain_patterns(missing)
    not_array = tmp_path / "not-array.json"
    not_array.write_text('{"name": "nope"}', encoding="utf-8")
    with pytest.raises(ValueError, match="must contain a JSON array"):
        load_chain_patterns(not_array)
    bad_shape = tmp_path / "bad-shape.json"
    bad_shape.write_text(
        json.dumps(
            [
                {
                    "name": "x",
                    "description": "y",
                    "sequence": [["BOLA"]],
                    "links": [],
                }
            ]
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="at least two steps"):
        load_chain_patterns(bad_shape)
    bad_link_count = tmp_path / "bad-links.json"
    bad_link_count.write_text(
        json.dumps(
            [
                {
                    "name": "x",
                    "description": "y",
                    "sequence": [["BOLA"], ["BFLA"], ["BOLA"]],
                    "links": ["same-owner"],
                }
            ]
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="one link per consecutive step pair"):
        load_chain_patterns(bad_link_count)


def test_chain_report_is_persisted_with_the_scan(tmp_path):
    db = ScanDatabase(tmp_path / "apex.db")
    try:
        scan_id = db.record_scan("http://127.0.0.1:5005", 3, 10)
        findings = [
            _finding(
                "FINDING-0007", FindingType.BFLA, FindingState.CONFIRMED,
                endpoint="/api/admin/users", owner="admin", kind="function",
                value="/api/admin/users",
            ),
            _finding("FINDING-0001", FindingType.BOLA, FindingState.CONFIRMED),
        ]
        report = compose_chains(findings, session_tenants=TENANTS)
        db.record_chain_report(scan_id, report)
        stored = db.list_chain_reports(scan_id)
        assert len(stored) == 1
        assert stored[0].chain_id == "CHAIN-0001"
        assert stored[0].pattern == "function-enumeration-to-object-access"
        assert stored[0].severity == ChainSeverity.HIGH
    finally:
        db.close()
