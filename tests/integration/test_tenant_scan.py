import json
from pathlib import Path

from apex.config.settings import ScanConfig
from apex.engine import ApexEngine
from apex.models.core import Identity, SessionSpec
from apex.models.findings import FindingState, FindingType

ORDER_PARAM = {"name": "order_id", "in": "path", "required": True, "schema": {"type": "string"}}
TENANT_PARAM = {"name": "tenant_id", "in": "path", "required": True, "schema": {"type": "string"}}

SPEC = {
    "openapi": "3.0.3",
    "paths": {
        "/api/orders/{order_id}": {"get": {"parameters": [ORDER_PARAM], "responses": {"200": {"description": "ok"}}}},
        "/api/secure/orders/{order_id}": {"get": {"parameters": [ORDER_PARAM], "responses": {"200": {"description": "ok"}}}},
        "/api/tenants/{tenant_id}/users": {"get": {"parameters": [TENANT_PARAM], "responses": {"200": {"description": "ok"}}}},
        "/api/secure/tenants/{tenant_id}/users": {"get": {"parameters": [TENANT_PARAM], "responses": {"200": {"description": "ok"}}}},
    },
}


def _scan(tmp_path, sessions):
    config = ScanConfig(
        output_dir=str(tmp_path / "evidence"),
        database_path=str(tmp_path / "apex.db"),
        rate_limit=1000,
    )
    return ApexEngine(config).scan(SPEC, sessions)


def test_tenant_scan_confirms_cross_tenant_leaks_not_enforced_routes(tmp_path, role_sessions):
    result = _scan(tmp_path, role_sessions)
    tenant = [f for f in result.findings if f.type == FindingType.TENANT_ISOLATION]

    # Order 1 (tenant red) is reachable from blue; order 2 (tenant blue)
    # is reachable from both red sessions; the red tenant user list is
    # reachable from blue. Every leak carries the foreign tenant's fields.
    assert {(f.endpoint, f.test_session, f.owner_session) for f in tenant} == {
        ("/api/orders/{order_id}", "b", "a"),
        ("/api/orders/{order_id}", "a", "b"),
        ("/api/orders/{order_id}", "admin", "b"),
        ("/api/tenants/{tenant_id}/users", "b", "a"),
    }
    assert all(f.state == FindingState.CONFIRMED for f in tenant)
    assert all(f.tenant.confidence == "high" for f in tenant)
    assert all(f.tenant.foreign_values for f in tenant)
    assert result.tenant_candidates == 8

    # The tenant-enforced routes produce no tenant findings, and no
    # tenant finding is emitted for them at all.
    assert not [f for f in tenant if f.endpoint.startswith("/api/secure/")]

    # The same access is also a BOLA finding (object ownership), with its
    # own evidence — the two types describe different violated properties.
    bola = [f for f in result.findings if f.type == FindingType.BOLA]
    assert {(f.endpoint, f.test_session) for f in bola} == {
        ("/api/orders/{order_id}", "b"),
        ("/api/tenants/{tenant_id}/users", "b"),
    }
    assert len(result.findings) == 6


def test_tenant_finding_evidence_records_tenant_boundary(tmp_path, role_sessions):
    result = _scan(tmp_path, role_sessions)
    finding = next(
        f for f in result.findings
        if f.type == FindingType.TENANT_ISOLATION and f.endpoint == "/api/orders/{order_id}" and f.test_session == "b"
    )
    metadata = json.loads((Path(finding.evidence_dir) / "metadata.json").read_text())
    assert metadata["tenant"]["foreign_values"] == ["red"]
    # Both configured sessions in tenant red match the observed value.
    assert metadata["tenant"]["matches_sessions"] == ["a", "admin"]
    assert metadata["extra"]["owner_tenant"] == "red"
    assert metadata["extra"]["actor_tenant"] == "blue"


# --- Negative tests: scenarios that must NOT be flagged -----------------


def test_same_tenant_sessions_produce_no_tenant_findings(tmp_path, vulnerable_api):
    """Two sessions in the same tenant cross a user boundary, not a
    tenant boundary: the access may still be BOLA, but it is never a
    tenant-isolation finding."""
    sessions = [
        SessionSpec(name="a", base_url=vulnerable_api, headers={"Authorization": "Bearer token-a"}, identity=Identity(user_id="alice", tenant_id="red"), known_resources={"order": ["1"], "tenant": ["red"]}),
        SessionSpec(name="admin", base_url=vulnerable_api, headers={"Authorization": "Bearer token-admin"}, identity=Identity(user_id="carol", tenant_id="red", role="admin")),
    ]
    result = _scan(tmp_path, sessions)
    assert result.tenant_candidates == 0
    assert not [f for f in result.findings if f.type == FindingType.TENANT_ISOLATION]
    # The cross-user access itself is still caught by the BOLA pass.
    assert [f for f in result.findings if f.type == FindingType.BOLA]


def test_sessions_without_tenant_metadata_never_confirm(tmp_path, vulnerable_api):
    """With no tenant_id on either session there is no tenant boundary to
    violate: cross-session access is still surfaced by the BOLA pass, but
    never as a tenant finding."""
    sessions = [
        SessionSpec(name="a", base_url=vulnerable_api, headers={"Authorization": "Bearer token-a"}, identity=Identity(user_id="alice"), known_resources={"order": ["1"], "tenant": ["red"]}),
        SessionSpec(name="b", base_url=vulnerable_api, headers={"Authorization": "Bearer token-b"}, identity=Identity(user_id="bob"), known_resources={"order": ["2"]}),
    ]
    result = _scan(tmp_path, sessions)
    assert result.tenant_candidates == 0
    assert not [f for f in result.findings if f.type == FindingType.TENANT_ISOLATION]
