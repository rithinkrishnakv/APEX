"""V4 safe workflow/state-mutation tests: planning, gating, classification."""

from apex.config.settings import ScanConfig
from apex.discovery.workflows import build_create_payload, plan_workflows
from apex.findings.classifier import classify_workflow_mutation
from apex.models.core import CreatedResource, Endpoint, Parameter, ParamLocation, ResponseSpec
from apex.models.findings import FindingState
from apex.mutation.engine import transition_value
from apex.mutation.registry import CreatedResourceRegistry
from apex.safety.governor import is_cleanup_allowed, is_mutation_endpoint_allowed
from apex.verification.workflow import verify_workflow_mutation


def _endpoint(path, method, body_schema=None, responses=None, params=None):
    return Endpoint(
        path=path,
        method=method,
        parameters=params or [],
        request_body_schema=body_schema or {},
        responses=responses or [],
    )


def _param(name):
    return Parameter(name=name, location=ParamLocation.PATH, required=True, json_schema={"type": "string"})


NOTE_BODY = {
    "type": "object",
    "required": ["title"],
    "properties": {
        "title": {"type": "string", "example": "apex-test-note"},
        "status": {"type": "string", "enum": ["open", "archived"]},
        "user_id": {"type": "string"},
    },
}
NOTE_RESPONSE = [ResponseSpec(status="201", content_type="application/json", json_schema={
    "type": "object",
    "properties": {"id": {"type": "string"}, "title": {"type": "string"}},
})]


def _note_endpoints(include_delete=True):
    endpoints = [
        _endpoint("/api/notes", "POST", NOTE_BODY, NOTE_RESPONSE),
        _endpoint("/api/notes/{note_id}", "GET", params=[_param("note_id")]),
        _endpoint("/api/notes/{note_id}", "PATCH", {
            "type": "object",
            "properties": {
                "title": {"type": "string"},
                "status": {"type": "string", "enum": ["open", "archived"]},
            },
        }, params=[_param("note_id")]),
    ]
    if include_delete:
        endpoints.append(_endpoint("/api/notes/{note_id}", "DELETE", params=[_param("note_id")]))
    return endpoints


def test_plan_workflows_builds_create_verify_transition_cleanup_cycle():
    plans = plan_workflows(_note_endpoints(), ScanConfig())
    assert len(plans) == 1
    plan = plans[0]
    assert plan.resource_kind == "note"
    assert plan.create_endpoint == "/api/notes"
    assert plan.create_payload == {"title": "apex-test-note"}
    assert plan.read_endpoint == "/api/notes/{note_id}"
    assert [(t.method, t.field) for t in plan.transitions] == [("PATCH", "status"), ("DELETE", None)]
    assert plan.cleanup_endpoint == "/api/notes/{note_id}"
    assert plan.id_field == "id"
    assert "user_id" not in plan.create_payload


def test_plan_workflows_refuses_plan_without_cleanup_endpoint():
    assert plan_workflows(_note_endpoints(include_delete=False), ScanConfig()) == []


def test_plan_workflows_refuses_plan_without_read_endpoint():
    endpoints = [
        _endpoint("/api/notes", "POST", NOTE_BODY, NOTE_RESPONSE),
        _endpoint("/api/notes/{note_id}", "DELETE", params=[_param("note_id")]),
    ]
    assert plan_workflows(endpoints, ScanConfig()) == []


def test_plan_workflows_drops_transition_with_no_safe_field():
    endpoints = _note_endpoints()
    endpoints[2] = _endpoint("/api/notes/{note_id}", "PATCH", {
        "type": "object",
        "properties": {"user_id": {"type": "string"}, "tenant_id": {"type": "string"}},
    }, params=[_param("note_id")])
    plans = plan_workflows(endpoints, ScanConfig())
    assert len(plans) == 1
    assert [(t.method, t.field) for t in plans[0].transitions] == [("DELETE", None)]
    assert any("dropped" in note for note in plans[0].notes)


def test_build_create_payload_uses_only_required_fields_and_skips_identity():
    payload, notes = build_create_payload(NOTE_BODY)
    assert payload == {"title": "apex-test-note"}
    claiming = dict(NOTE_BODY)
    claiming["required"] = ["title", "user_id"]
    claimed_payload, claimed_notes = build_create_payload(claiming)
    assert claimed_payload == {"title": "apex-test-note"}
    assert any("user_id" in note for note in claimed_notes)
    empty, _ = build_create_payload({"type": "object", "properties": {"title": {"type": "string"}}})
    assert empty == {}


def test_transition_value_moves_enum_string_number_and_boolean():
    assert transition_value({"type": "string", "enum": ["open", "archived"]}, "open") == "archived"
    assert transition_value({"type": "string", "enum": ["open", "archived"]}, "archived") == "open"
    assert transition_value({"type": "string"}, "open") == "apex-mutated"
    assert transition_value({"type": "integer"}, 4) == 5
    assert transition_value({"type": "boolean"}, True) is False
    assert transition_value({"type": "object"}, {}) is None
    assert transition_value({}, "x") is None


def test_classify_workflow_mutation_matrix():
    confirmed = classify_workflow_mutation(
        create_status=201, test_statuses=[200, 200, 200], state_changed=True, transition="PATCH status"
    )
    assert confirmed == (
        FindingState.CONFIRMED,
        "session other than the owner reproducibly applied PATCH status to the owner's "
        "resource and the owner's verification read confirms the change",
    )
    likely = classify_workflow_mutation(
        create_status=201, test_statuses=[200, 403, 200], state_changed=True, transition="DELETE"
    )
    assert likely[0] == FindingState.LIKELY
    unproven = classify_workflow_mutation(
        create_status=201, test_statuses=[200, 200], state_changed=False, transition="PATCH status"
    )
    assert unproven[0] == FindingState.UNPROVEN
    denied = classify_workflow_mutation(
        create_status=201, test_statuses=[403, 403], state_changed=False, transition="PATCH status"
    )
    assert denied[0] == FindingState.FALSE_POSITIVE
    no_create = classify_workflow_mutation(
        create_status=400, test_statuses=[200], state_changed=True, transition="DELETE"
    )
    assert no_create[0] == FindingState.FALSE_POSITIVE
    assert verify_workflow_mutation(201, [200], True, "DELETE")[0] == FindingState.CONFIRMED


def test_mutation_governor_blocks_when_disabled_and_delete_without_registry():
    config = ScanConfig()
    post = _endpoint("/api/notes", "POST", NOTE_BODY)
    delete = _endpoint("/api/notes/{note_id}", "DELETE", params=[_param("note_id")])
    assert not is_mutation_endpoint_allowed(post, config)
    registry = CreatedResourceRegistry()
    resource = CreatedResource(kind="note", value="7", owner_session="a", cleanup_endpoint="/api/notes/{note_id}")
    assert not is_cleanup_allowed(delete, config, registry, resource)

    enabled = ScanConfig(mutation_enabled=True)
    assert is_mutation_endpoint_allowed(post, enabled)
    assert not is_cleanup_allowed(delete, enabled, registry, resource)
    registry.register(resource)
    assert is_cleanup_allowed(delete, enabled, registry, resource)
    other = CreatedResource(kind="note", value="8", owner_session="a", cleanup_endpoint="/api/notes/{note_id}")
    assert not is_cleanup_allowed(delete, enabled, registry, other)
    registry.remove(resource)
    assert not is_cleanup_allowed(delete, enabled, registry, resource)
