import base64
import json
import pathlib

from apex.config.settings import ScanConfig
from apex.engine import ApexEngine
from apex.models.core import Identity, SessionSpec
from apex.models.findings import FindingType


def jwt(claims):
    def enc(o):
        return base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")
    return f"{enc({'alg':'none'})}.{enc(claims)}.sig"


def test_token_confusion_expired_and_mixed(vulnerable_api, tmp_path):
    expired = jwt({"sub": "alice", "iss": "issuer-a", "aud": "other-api", "exp": 1000})
    sessions = [
        SessionSpec(name="a", base_url=vulnerable_api,
                    headers={"Authorization": f"Bearer {expired}"},
                    cookies={"session": "token-a"},
                    identity=Identity(user_id="alice", tenant_id="red", role="member",
                                      expected_audience="apex-fixture"),
                    known_resources={"order": ["1"]}),
        SessionSpec(name="b", base_url=vulnerable_api,
                    headers={"Authorization": "Bearer token-b"},
                    cookies={"session": "token-b"},
                    identity=Identity(user_id="bob", tenant_id="blue", role="member"),
                    known_resources={"order": ["2"]}),
    ]
    spec = json.loads(pathlib.Path("examples/openapi.json").read_text())
    cfg = ScanConfig(output_dir=str(tmp_path / "ev"), database_path=str(tmp_path / "db"),
                     rate_limit=1000, token_checks_enabled=True, repeats=2)
    result = ApexEngine(cfg).scan(spec, sessions)
    token_findings = [f for f in result.findings if f.type is FindingType.TOKEN_CONFUSION]
    experiments = {(f.token.experiment, f.endpoint) for f in token_findings}
    assert ("expired-token", "/api/profile") in experiments
    assert ("audience-mismatch", "/api/profile") in experiments
    assert ("mixed-credentials", "/api/profile") in experiments
    assert not [f for f in token_findings if f.endpoint == "/api/secure/profile"]
    assert result.token_report is not None
    assert expired not in result.token_report.model_dump_json()


def test_token_checks_off_by_default(role_sessions, tmp_path):
    spec = json.loads(pathlib.Path("examples/openapi.json").read_text())
    cfg = ScanConfig(output_dir=str(tmp_path / "ev"), database_path=str(tmp_path / "db"),
                     rate_limit=1000)
    result = ApexEngine(cfg).scan(spec, role_sessions)
    assert result.token_report is None
    assert not [f for f in result.findings if f.type is FindingType.TOKEN_CONFUSION]
