import json
from pathlib import Path

from apex.config.settings import ScanConfig
from apex.engine import ApexEngine
from apex.models.findings import FindingState, FindingType

SPEC = {
    "openapi": "3.0.3",
    "paths": {
        "/api/admin/users": {"get": {"tags": ["admin"], "summary": "Admin user listing with no role check", "responses": {"200": {"description": "ok"}}}},
        "/api/admin/reports": {"get": {"tags": ["admin"], "summary": "Admin report function with role enforcement", "responses": {"200": {"description": "ok"}}}},
        "/api/admin/export": {"get": {"tags": ["admin"], "summary": "Admin-owned export served to any authenticated session", "responses": {"200": {"description": "ok"}}}},
    },
}


def _scan(tmp_path, role_sessions):
    config = ScanConfig(
        output_dir=str(tmp_path / "evidence"),
        database_path=str(tmp_path / "apex.db"),
        rate_limit=1000,
    )
    return ApexEngine(config).scan(SPEC, role_sessions)


def test_function_scan_confirms_bfla_and_role_boundary(tmp_path, role_sessions):
    result = _scan(tmp_path, role_sessions)
    assert result.function_candidates == 3

    bfla = [f for f in result.findings if f.type == FindingType.BFLA]
    boundary = [f for f in result.findings if f.type == FindingType.ROLE_BOUNDARY]

    # Both member sessions invoke the unchecked admin function and receive
    # the admin baseline's response: reproducible BFLA, confirmed.
    assert {(f.endpoint, f.test_session) for f in bfla} == {
        ("/api/admin/users", "a"),
        ("/api/admin/users", "b"),
    }
    assert all(f.state == FindingState.CONFIRMED for f in bfla)
    assert all(f.owner_session == "admin" for f in bfla)

    # The export's body differs per role, so BFLA cannot confirm; the leak
    # is proven by ownership evidence naming the admin session instead.
    assert {(f.endpoint, f.test_session) for f in boundary} == {
        ("/api/admin/export", "a"),
        ("/api/admin/export", "b"),
    }
    assert all(f.state == FindingState.CONFIRMED for f in boundary)
    assert all(f.owner_session == "admin" for f in boundary)

    # The role-enforced function produces no findings at all.
    assert not [f for f in result.findings if f.endpoint == "/api/admin/reports"]
    assert len(result.findings) == 4


def test_function_finding_evidence_records_role_expectation(tmp_path, role_sessions):
    result = _scan(tmp_path, role_sessions)
    finding = next(f for f in result.findings if f.type == FindingType.BFLA)
    metadata = json.loads((Path(finding.evidence_dir) / "metadata.json").read_text())
    assert metadata["extra"]["role_expectation"] == "UNPRIVILEGED"
    assert metadata["extra"]["candidate_signals"]


# --- Negative tests: scenarios that must NOT be flagged -----------------


def test_privileged_sessions_are_not_flagged(tmp_path, vulnerable_api):
    """Two sessions that are both legitimately inside the role boundary
    produce no findings, even on the unchecked admin function."""
    from apex.models.core import Identity, SessionSpec

    sessions = [
        SessionSpec(name="admin", base_url=vulnerable_api, headers={"Authorization": "Bearer token-admin"}, identity=Identity(user_id="carol", tenant_id="red", role="admin")),
        SessionSpec(name="admin-2", base_url=vulnerable_api, headers={"Authorization": "Bearer token-admin"}, identity=Identity(user_id="carol", tenant_id="red", role="admin")),
    ]
    config = ScanConfig(
        output_dir=str(tmp_path / "evidence"),
        database_path=str(tmp_path / "apex.db"),
        rate_limit=1000,
    )
    result = ApexEngine(config).scan(SPEC, sessions)
    assert result.function_candidates == 3
    assert result.findings == []


def test_sessions_without_role_metadata_never_confirm(tmp_path, vulnerable_api):
    """With no role metadata there is no expectation to violate: the
    unchecked function is still surfaced, but only as UNPROVEN — a
    CONFIRMED function finding requires role evidence."""
    from apex.models.core import Identity, SessionSpec

    sessions = [
        SessionSpec(name="a", base_url=vulnerable_api, headers={"Authorization": "Bearer token-a"}, identity=Identity(user_id="alice", tenant_id="red")),
        SessionSpec(name="b", base_url=vulnerable_api, headers={"Authorization": "Bearer token-b"}, identity=Identity(user_id="bob", tenant_id="blue")),
    ]
    config = ScanConfig(
        output_dir=str(tmp_path / "evidence"),
        database_path=str(tmp_path / "apex.db"),
        rate_limit=1000,
    )
    result = ApexEngine(config).scan(SPEC, sessions)
    assert all(f.state != FindingState.CONFIRMED for f in result.findings)
    users = [f for f in result.findings if f.endpoint == "/api/admin/users"]
    assert users and all(f.state == FindingState.UNPROVEN for f in users)
