import json

from apex.cli.main import main
from apex.models.findings import Finding, FindingState, FindingType
from apex.regression.diffing import (
    baseline_from_payload,
    build_baseline,
    diff_baselines,
    fingerprint,
    load_baseline,
    write_baseline,
)


def finding(state=FindingState.CONFIRMED, endpoint="/api/orders/{id}", value="1"):
    return Finding(finding_id="FINDING-0001", type=FindingType.BOLA, state=state,
                   endpoint=endpoint, method="GET", resource_kind="order",
                   resource_value=value, owner_session="a", test_session="b")


def test_fingerprint_ignores_volatile_resource_value():
    assert fingerprint(finding(value="1")) == fingerprint(finding(value="999"))


def test_diff_new_resolved_worsened():
    old = build_baseline([finding(FindingState.UNPROVEN),
                          finding(endpoint="/old")], target="https://api.example.test/x")
    new = build_baseline([finding(FindingState.CONFIRMED),
                          finding(endpoint="/new")])
    diff = diff_baselines(old, new)
    assert len(diff.new) == 1 and len(diff.resolved) == 1
    assert len(diff.worsened) == 1 and diff.has_regression
    assert old.target_host == "api.example.test"


def test_no_regression_when_resolved():
    old = build_baseline([finding()])
    diff = diff_baselines(old, build_baseline([]))
    assert len(diff.resolved) == 1 and not diff.has_regression


def test_baseline_roundtrip_and_scan_payload(tmp_path):
    baseline = build_baseline([finding()], scan_id=7)
    path = write_baseline(baseline, tmp_path / "base.json")
    assert load_baseline(path) == baseline
    scan_payload = {"findings": [finding().model_dump(mode="json")]}
    assert baseline_from_payload(scan_payload).findings[0].fingerprint == fingerprint(finding())
    assert "evidence" not in path.read_text()


def test_cli_diff_exit_codes(tmp_path, capsys):
    old = write_baseline(build_baseline([]), tmp_path / "old.json")
    new = write_baseline(build_baseline([finding()]), tmp_path / "new.json")
    assert main(["diff", str(old), str(new)]) == 1
    assert "NEW" in capsys.readouterr().out
    assert main(["diff", str(new), str(old), "--format", "json"]) == 0
    json.loads(capsys.readouterr().out)
