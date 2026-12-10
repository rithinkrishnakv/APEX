"""V6 integration: attack-chain composition over a full fixture scan."""

import json
from pathlib import Path

from app import NOTES

from apex.chains.engine import ChainSeverity
from apex.config.settings import ScanConfig
from apex.engine import ApexEngine, load_openapi_file
from apex.storage.database import ScanDatabase

SPEC_PATH = Path(__file__).resolve().parents[2] / "examples" / "openapi.json"


def _config(tmp_path, **kwargs):
    kwargs.setdefault("output_dir", str(tmp_path / "evidence"))
    kwargs.setdefault("database_path", str(tmp_path / "apex.db"))
    kwargs.setdefault("rate_limit", 1000)
    kwargs.setdefault("max_requests", 1000)
    return ScanConfig(**kwargs)


def _pairs(report):
    return {
        (chain.pattern, tuple(step.finding_id for step in chain.steps))
        for chain in report.chains
    }


def test_full_scan_composes_ten_chains(tmp_path, role_sessions):
    assert not NOTES
    result = ApexEngine(_config(tmp_path, mutation_enabled=True)).scan(
        load_openapi_file(SPEC_PATH), role_sessions
    )
    assert len(result.findings) == 22
    report = result.chain_report
    assert report is not None
    assert len(report.chains) == 10
    assert all(chain.severity == ChainSeverity.HIGH for chain in report.chains)
    assert all(chain.caveat.startswith("A chain is composed") for chain in report.chains)
    assert [chain.chain_id for chain in report.chains] == [f"CHAIN-{n:04d}" for n in range(1, 11)]
    pairs = _pairs(report)
    # Tenant enumeration feeding object access: session-b lists red's
    # users, then reads session-a's order and red's user list.
    assert ("tenant-enumeration-to-object-access", ("FINDING-0006", "FINDING-0001")) in pairs
    assert ("tenant-enumeration-to-object-access", ("FINDING-0006", "FINDING-0002")) in pairs
    # Privileged-function use feeding object access: each function
    # finding by session-b composes with each BOLA finding by session-b.
    for first in ("FINDING-0008", "FINDING-0010"):
        for second in ("FINDING-0001", "FINDING-0002"):
            assert ("function-enumeration-to-object-access", (first, second)) in pairs
    # Read feeding write against the same victim: each BOLA finding
    # against session-a composes with each workflow finding by
    # session-b on a note session-a created.
    for first in ("FINDING-0001", "FINDING-0002"):
        for second in ("FINDING-0011", "FINDING-0012"):
            assert ("read-to-write-same-victim", (first, second)) in pairs
    # Every chain is one actor's story, and every step links onward
    # with the evidence that connects it to the previous step.
    for chain in report.chains:
        assert len({step.test_session for step in chain.steps}) == 1
        assert chain.actor_session == chain.steps[0].test_session
        assert all(step.link for step in chain.steps[1:])
        assert "session b" in chain.summary
    # Chains persist with the scan, next to the invariant report.
    db = ScanDatabase(tmp_path / "apex.db")
    try:
        stored = db.list_chain_reports(1)
    finally:
        db.close()
    assert len(stored) == 10
    assert stored[0].chain_id == "CHAIN-0001"
    assert stored[0].pattern == "tenant-enumeration-to-object-access"
    assert not NOTES
    assert result.leftover_resources == []


def test_read_only_scan_composes_six_chains(tmp_path, role_sessions):
    result = ApexEngine(_config(tmp_path)).scan(
        load_openapi_file(SPEC_PATH), role_sessions
    )
    assert len(result.findings) == 10
    report = result.chain_report
    assert report is not None
    assert len(report.chains) == 6
    assert all(chain.severity == ChainSeverity.HIGH for chain in report.chains)
    patterns = {chain.pattern for chain in report.chains}
    assert patterns == {
        "tenant-enumeration-to-object-access",
        "function-enumeration-to-object-access",
    }
    assert "read-to-write-same-victim" not in patterns


def test_secure_only_spec_composes_no_chains(tmp_path, sessions):
    spec = {"openapi": "3.0.3", "paths": {
        "/api/secure/orders/{order_id}": {"get": {"parameters": [{"name": "order_id", "in": "path", "required": True, "schema": {"type": "string"}}], "responses": {"200": {"description": "ok"}}}},
    }}
    result = ApexEngine(_config(tmp_path)).scan(spec, sessions)
    assert result.findings == []
    report = result.chain_report
    assert report is not None
    assert report.chains == []
    assert any("no findings composed" in note for note in report.notes)


def test_chains_can_be_disabled(tmp_path, role_sessions):
    result = ApexEngine(_config(tmp_path, chains_enabled=False)).scan(
        load_openapi_file(SPEC_PATH), role_sessions
    )
    assert result.chain_report is None
    assert len(result.findings) == 10  # read-only passes only; mutation off


def test_custom_patterns_file_replaces_built_in_patterns(tmp_path, role_sessions):
    patterns_path = tmp_path / "patterns.json"
    patterns_path.write_text(
        json.dumps(
            [
                {
                    "name": "read-to-write-only",
                    "description": "Only the read-to-write composition.",
                    "sequence": [["BOLA"], ["WORKFLOW_MUTATION"]],
                    "links": ["same-owner"],
                }
            ]
        ),
        encoding="utf-8",
    )
    result = ApexEngine(
        _config(tmp_path, mutation_enabled=True, chain_patterns_file=str(patterns_path))
    ).scan(load_openapi_file(SPEC_PATH), role_sessions)
    report = result.chain_report
    assert report is not None
    assert len(report.chains) == 4
    assert {chain.pattern for chain in report.chains} == {"read-to-write-only"}
    assert all(chain.severity == ChainSeverity.HIGH for chain in report.chains)
