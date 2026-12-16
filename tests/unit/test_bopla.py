import json
import pathlib

from apex.config.settings import ScanConfig
from apex.discovery.properties import plan_property_tests, protected_category, submitted_value
from apex.findings.classifier import classify_bopla, classify_property_exposure
from apex.models.core import Identity, SessionSpec
from apex.models.findings import FindingState
from apex.openapi.parser import parse_openapi


def spec():
    return json.loads(pathlib.Path("examples/openapi.json").read_text())

def test_candidates_protected_only():
    cands = plan_property_tests(parse_openapi(spec()), ScanConfig())
    fields = {c.field for c in cands}
    assert {"role", "is_admin", "user_id", "tenant_id"} <= fields
    assert "title" not in fields and "status" not in fields
    assert all(c.basis for c in cands)
    assert {c.mode for c in cands} == {"create", "update"}

def test_declared_writable_nonprotected_skipped():
    assert protected_category("title") is None
    assert protected_category("is_admin") == "role"

def test_classifier_requires_applied_and_basis():
    base = {"create_or_baseline_status": 201, "test_statuses": [200, 200], "field": "role"}
    assert classify_bopla(**base, applied=True, basis=["x"])[0] is FindingState.CONFIRMED
    assert classify_bopla(**base, applied=False, basis=["x"])[0] is FindingState.FALSE_POSITIVE
    assert classify_bopla(**base, applied=True, basis=[])[0] is FindingState.UNPROVEN
    assert classify_bopla(create_or_baseline_status=201, test_statuses=[403],
                          applied=False, basis=["x"], field="role")[0] is FindingState.FALSE_POSITIVE

def test_exposure_never_confirms():
    assert classify_property_exposure(field="token", present=True, reproducible=True)[0] is FindingState.LIKELY
    assert classify_property_exposure(field="token", present=False, reproducible=False)[0] is FindingState.FALSE_POSITIVE

def test_submitted_value_uses_other_session_identity():
    cands = [c for c in plan_property_tests(parse_openapi(spec()), ScanConfig()) if c.field == "tenant_id"]
    owner = SessionSpec(name="a", base_url="http://x", identity=Identity(user_id="alice", tenant_id="red", role="member"))
    other = SessionSpec(name="b", base_url="http://x", identity=Identity(user_id="bob", tenant_id="blue", role="member"))
    assert submitted_value(cands[0], owner, [owner, other], ScanConfig(), "red") == "blue"
