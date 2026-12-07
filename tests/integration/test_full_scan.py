from apex.config.settings import ScanConfig
from apex.engine import ApexEngine
from apex.models.findings import FindingState, FindingType


def test_end_to_end_scan_finds_vulnerable_route_not_secure_route(tmp_path, sessions):
    spec = {"openapi": "3.0.3", "paths": {
        "/api/orders/{order_id}": {"get": {"parameters": [{"name": "order_id", "in": "path", "required": True, "schema": {"type": "string"}}], "responses": {"200": {"description": "ok"}}}},
        "/api/secure/orders/{order_id}": {"get": {"parameters": [{"name": "order_id", "in": "path", "required": True, "schema": {"type": "string"}}], "responses": {"200": {"description": "ok"}}}},
    }}
    result = ApexEngine(ScanConfig(output_dir=str(tmp_path / "evidence"), database_path=str(tmp_path / "apex.db"), rate_limit=1000)).scan(spec, sessions)
    # One BOLA finding (session b reads session a's order) plus one
    # TENANT_ISOLATION finding per cross-tenant direction: b reads a's
    # order (tenant red) and a reads b's order (tenant blue). The
    # ownership-enforced route produces nothing in either pass.
    assert len(result.findings) == 3
    bola = [f for f in result.findings if f.type == FindingType.BOLA]
    assert len(bola) == 1
    assert bola[0].state == FindingState.CONFIRMED
    assert bola[0].endpoint == "/api/orders/{order_id}"
    assert "secret" not in (tmp_path / "evidence" / bola[0].finding_id / "request-test.txt").read_text()

    tenant = [f for f in result.findings if f.type == FindingType.TENANT_ISOLATION]
    assert {(f.endpoint, f.test_session, f.owner_session) for f in tenant} == {
        ("/api/orders/{order_id}", "b", "a"),
        ("/api/orders/{order_id}", "a", "b"),
    }
    assert all(f.state == FindingState.CONFIRMED for f in tenant)
    assert all(f.tenant.confidence == "high" for f in tenant)
    assert all(f.tenant.foreign_values for f in tenant)
    assert not [f for f in result.findings if f.endpoint == "/api/secure/orders/{order_id}"]
