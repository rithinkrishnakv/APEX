import base64
import json

from apex.findings.classifier import classify_token_confusion
from apex.models.core import Identity, SessionSpec
from apex.models.findings import FindingState
from apex.tokens.inventory import inventory_session, parse_jwt_claims


def jwt(claims):
    def enc(o):
        return base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")
    return f"{enc({'alg':'none'})}.{enc(claims)}.sig"


def test_parse_and_inventory_expired():
    token = jwt({"sub": "alice", "iss": "issuer-a", "aud": "other", "exp": 1000})
    assert parse_jwt_claims(token)["sub"] == "alice"
    s = SessionSpec(name="a", base_url="http://x", headers={"Authorization": f"Bearer {token}"},
                    cookies={"session": "cookie-value"},
                    identity=Identity(user_id="alice", expected_audience="apex-fixture"))
    inv = inventory_session(s, now=2000)
    assert inv.is_jwt and inv.expired and inv.audience == "other"
    assert inv.mechanisms == ["header", "cookie"]
    assert token not in inv.model_dump_json()
    assert "cookie-value" not in inv.model_dump_json()


def test_opaque_token_not_jwt():
    s = SessionSpec(name="a", base_url="http://x", headers={"Authorization": "Bearer opaque"})
    inv = inventory_session(s)
    assert not inv.is_jwt and inv.fingerprint


def test_classifier():
    assert classify_token_confusion(experiment="expired-token", accepted=True,
        reproducible=True, declared_expectation=True)[0] is FindingState.CONFIRMED
    assert classify_token_confusion(experiment="mixed-credentials", accepted=True,
        reproducible=True, declared_expectation=True)[0] is FindingState.LIKELY
    assert classify_token_confusion(experiment="expired-token", accepted=False,
        reproducible=False, declared_expectation=True)[0] is FindingState.FALSE_POSITIVE
