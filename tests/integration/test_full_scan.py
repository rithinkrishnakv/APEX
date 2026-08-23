from apex.config.settings import ScanConfig
from apex.engine import ApexEngine
from apex.models.findings import FindingState


def test_end_to_end_scan_finds_vulnerable_route_not_secure_route(tmp_path, sessions):
    spec = {"openapi": "3.0.3", "paths": {
        "/api/orders/{order_id}": {"get": {"parameters": [{"name": "order_id", "in": "path", "required": True, "schema": {"type": "string"}}], "responses": {"200": {"description": "ok"}}}},
        "/api/secure/orders/{order_id}": {"get": {"parameters": [{"name": "order_id", "in": "path", "required": True, "schema": {"type": "string"}}], "responses": {"200": {"description": "ok"}}}},
    }}
    result = ApexEngine(ScanConfig(output_dir=str(tmp_path / "evidence"), database_path=str(tmp_path / "apex.db"), rate_limit=1000)).scan(spec, sessions)
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.state == FindingState.CONFIRMED
    assert finding.endpoint == "/api/orders/{order_id}"
    assert "secret" not in (tmp_path / "evidence" / finding.finding_id / "request-test.txt").read_text()
