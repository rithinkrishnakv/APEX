"""V4 integration: workflow mutation against the fixture API."""

import json
from pathlib import Path

from app import NOTES

from apex.config.settings import ScanConfig
from apex.engine import ApexEngine, load_openapi_file
from apex.models.findings import FindingState, FindingType

SPEC_PATH = Path(__file__).resolve().parents[2] / "examples" / "openapi.json"


def _config(tmp_path, **kwargs):
    kwargs.setdefault("output_dir", str(tmp_path / "evidence"))
    kwargs.setdefault("database_path", str(tmp_path / "apex.db"))
    kwargs.setdefault("rate_limit", 1000)
    kwargs.setdefault("max_requests", 1000)
    return ScanConfig(**kwargs)


def test_workflow_scan_confirms_vulnerable_transitions_not_enforced_ones(tmp_path, role_sessions):
    assert not NOTES
    result = ApexEngine(_config(tmp_path, mutation_enabled=True)).scan(
        load_openapi_file(SPEC_PATH), role_sessions
    )
    assert result.workflow_candidates == 2
    assert {plan.resource_kind for plan in result.workflow_plans} == {"note"}
    assert {plan.create_endpoint for plan in result.workflow_plans} == {
        "/api/notes", "/api/secure/notes",
    }
    workflow = [f for f in result.findings if f.type == FindingType.WORKFLOW_MUTATION]
    # Every ordered session pair (6) times two transitions (PATCH, DELETE)
    # on the vulnerable note route; the enforced route produces none.
    assert len(workflow) == 12
    assert all(f.state == FindingState.CONFIRMED for f in workflow)
    assert {(f.endpoint, f.method, f.owner_session, f.test_session) for f in workflow} == {
        ("/api/notes/{note_id}", method, owner, actor)
        for method in ("PATCH", "DELETE")
        for owner in ("a", "b", "admin")
        for actor in ("a", "b", "admin")
        if owner != actor
    }
    assert all(f.workflow.state_changed for f in workflow)
    assert all(f.workflow.cleanup_status in ("deleted", "already_gone") for f in workflow)
    assert not [f for f in result.findings if f.endpoint == "/api/secure/notes/{note_id}"]
    # The documented quick-start totals still hold alongside the new pass.
    assert len(result.findings) == 22
    assert not NOTES, "every created note must be cleaned up"
    assert result.leftover_resources == []
    evidence = json.loads(
        (tmp_path / "evidence" / workflow[0].finding_id / "metadata.json").read_text()
    )
    assert evidence["workflow"]["state_changed"] is True
    assert evidence["workflow"]["cleanup_status"] in ("deleted", "already_gone")


def test_workflow_dry_run_plans_but_sends_no_state_changing_request(tmp_path, sessions):
    assert not NOTES
    result = ApexEngine(_config(tmp_path, mutation_enabled=True, mutation_dry_run=True)).scan(
        load_openapi_file(SPEC_PATH), sessions
    )
    assert result.workflow_candidates == 2
    assert len(result.workflow_plans) == 2
    assert "POST /api/notes" in result.workflow_plans[0].describe()
    assert not [f for f in result.findings if f.type == FindingType.WORKFLOW_MUTATION]
    assert not NOTES
    assert result.leftover_resources == []
    assert any("dry-run" in w for w in result.warnings)


def test_workflow_pass_is_off_by_default(tmp_path, sessions):
    assert not NOTES
    result = ApexEngine(_config(tmp_path)).scan(load_openapi_file(SPEC_PATH), sessions)
    assert result.workflow_candidates == 0
    assert result.workflow_plans == []
    assert not [f for f in result.findings if f.type == FindingType.WORKFLOW_MUTATION]
    assert not NOTES
