import json
import pathlib

from apex.cli.main import main
from apex.regression.diffing import load_baseline


def test_scan_baseline_out_and_diff(vulnerable_api, tmp_path):
    # Example sessions point at port 5005; rewrite to the fixture port.
    session_files = []
    for name in ("session-a", "session-b"):
        data = json.loads(pathlib.Path(f"examples/{name}.json").read_text())
        data["base_url"] = vulnerable_api
        path = tmp_path / f"{name}.json"
        path.write_text(json.dumps(data))
        session_files.append(str(path))
    baseline = tmp_path / "baseline.json"
    code = main(["scan", "--spec", "examples/openapi.json",
                 "--session", session_files[0], "--session", session_files[1],
                 "--format", "json", "--output-dir", str(tmp_path / "ev"),
                 "--database", str(tmp_path / "db"), "--baseline-out", str(baseline),
                 "--rate-limit", "1000"])
    assert code == 1  # confirmed findings on the vulnerable fixture
    loaded = load_baseline(baseline)
    assert loaded.findings and loaded.scan_id is not None
    assert main(["diff", str(baseline), str(baseline)]) == 0
