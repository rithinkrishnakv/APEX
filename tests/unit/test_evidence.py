from apex.evidence.store import EvidenceStore
from apex.models.core import NormalizedResponse, PreparedRequest
from apex.models.findings import Finding, FindingState


def test_evidence_never_writes_bearer_token(tmp_path):
    finding = Finding(finding_id="FINDING-0001", state=FindingState.UNPROVEN, endpoint="/x", method="GET", resource_kind="x", resource_value="1", owner_session="a", test_session="b")
    req = PreparedRequest(method="GET", url="https://example.test/x", headers={"Authorization": "Bearer secret"})
    response = NormalizedResponse(request_url=req.url, status=200, json_body={"access_token": "also-secret"})
    folder = EvidenceStore(tmp_path).write(finding, req, req, response, response, [])
    rendered = "".join(path.read_text() for path in folder.iterdir())
    assert "secret" not in rendered and "also-secret" not in rendered
