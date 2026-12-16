import hashlib
import json

import httpx
import pytest
from pydantic import ValidationError

from apex.cli.main import _sarif, main
from apex.config.settings import ScanConfig
from apex.evidence.store import EvidenceStore
from apex.http.client import HttpClient
from apex.models.core import NormalizedResponse, PreparedRequest, SessionSpec
from apex.models.findings import Finding, FindingState
from apex.storage.database import ScanDatabase
from apex.util.redact import redact_text, redact_url


def test_config_validation_fails_fast():
    for kwargs in ({"rate_limit": 0}, {"timeout": 0}, {"repeats": 0},
                   {"concurrency": 4}, {"log_level": "loud"},
                   {"graphql_path": "https://evil.example/graphql"}):
        with pytest.raises(ValidationError):
            ScanConfig(**kwargs)


def test_session_validation():
    with pytest.raises(ValidationError):
        SessionSpec(name="a", base_url="ftp://example.test")
    with pytest.raises(ValidationError):
        SessionSpec(name="a", base_url="https://user:pass@example.test")
    assert SessionSpec(name=" a ", base_url="https://example.test/").base_url == "https://example.test"


def test_http_retries_idempotent_only():
    calls = {"GET": 0, "POST": 0}
    def handler(request):
        calls[request.method] += 1
        if calls[request.method] == 1:
            return httpx.Response(503, json={"error": "busy"})
        return httpx.Response(200, json={"ok": True})
    cfg = ScanConfig(allowed_hosts=["example.test"], rate_limit=1000, max_retries=2)
    client = HttpClient(cfg)
    client._client = httpx.Client(transport=httpx.MockTransport(handler))
    try:
        assert client.request("GET", "https://example.test/x").status == 200
        assert calls["GET"] == 2
        assert client.request("POST", "https://example.test/x", json_body={}).status == 503
        assert calls["POST"] == 1  # state-changing never retried
    finally:
        client.close()


def test_redaction_url_jwt_kv():
    assert "secret" not in redact_url("https://user:pass@example.test/x?token=secret&a=1")
    assert "eyJ" not in redact_text("t=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart")
    assert "hunter2" not in redact_text("password=hunter2 next")


def test_evidence_manifest_and_redacted_extra(tmp_path):
    finding = Finding(finding_id="FINDING-0001", state=FindingState.UNPROVEN,
                      endpoint="/x", method="GET", resource_kind="x",
                      resource_value="1", owner_session="a", test_session="b")
    req = PreparedRequest(method="GET", url="https://example.test/x?token=secret",
                          headers={"Authorization": "Bearer secret"})
    resp = NormalizedResponse(request_url=req.url, status=200, json_body={"ok": True})
    folder = EvidenceStore(tmp_path).write(finding, req, req, resp, resp, [],
                                           {"api_key": "secret"})
    rendered = "".join(p.read_text() for p in folder.iterdir())
    assert "secret" not in rendered
    manifest = json.loads((folder / "manifest.json").read_text())
    for name, digest in manifest["sha256"].items():
        assert hashlib.sha256((folder / name).read_bytes()).hexdigest() == digest


def test_database_findings_do_not_overwrite_across_scans(tmp_path):
    db = ScanDatabase(tmp_path / "db.sqlite")
    finding = Finding(finding_id="FINDING-0001", state=FindingState.CONFIRMED,
                      endpoint="/x", method="GET", resource_kind="x",
                      resource_value="1", owner_session="a", test_session="b")
    s1 = db.record_scan("https://example.test", 1, 1)
    db.record_findings(s1, [finding])
    s2 = db.record_scan("https://example.test", 1, 1)
    db.record_findings(s2, [finding])
    assert len(db.list_findings()) == 2
    assert len(db.list_findings(s1)) == 1
    assert db.latest_scan_id() == s2
    db.close()


def test_sarif_and_version(capsys):
    sarif = _sarif({"findings": [{"type": "BOLA", "state": "CONFIRMED",
                    "method": "GET", "endpoint": "/api/orders/{id}",
                    "reason": "evidence", "finding_id": "FINDING-0001"}]})
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"][0]["level"] == "error"
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert "apex 10." in capsys.readouterr().out
