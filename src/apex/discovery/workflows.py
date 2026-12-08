# src/apex/discovery/workflows.py
"""Safe workflow planning: create → verify → transition → cleanup cycles.

A workflow plan is derived deterministically from the OpenAPI spec
before any request is sent. It matches a collection create endpoint
(POST, no path parameters) with a single-resource read endpoint (GET,
one path parameter) and the state-changing endpoints (PATCH/PUT/DELETE)
on that same resource path, all sharing one resource kind.

Safety rules enforced at planning time, not at execution time:

- A plan is only built when a DELETE endpoint exists on the resource
  path: a workflow APEX cannot clean up is never executed.
- Create payloads use only ``required`` schema fields and never carry
  identity/ownership fields (``user_id``, ``tenant_id``, ``role``, ...):
  the created resource's ownership must come from the authenticated
  session, never from a client-supplied claim.
- Transition bodies change exactly one scalar field, chosen from the
  transition endpoint's own schema; a transition whose body cannot be
  built safely is dropped from the plan rather than guessed at.
- Planning sends no requests: a dry run is the plan itself.
"""

from __future__ import annotations

from typing import Any

from apex.config.settings import ScanConfig
from apex.models.core import Endpoint, WorkflowPlan, WorkflowTransition

# Fields that assert identity or ownership. They are never written into a
# create payload or a transition body: ownership is the session's, not the
# client's to claim.
IDENTITY_FIELD_NAMES = {
    "user_id",
    "userid",
    "owner_id",
    "ownerid",
    "account_id",
    "accountid",
    "customer_id",
    "customerid",
    "tenant_id",
    "tenantid",
    "organization_id",
    "organizationid",
    "org_id",
    "orgid",
    "workspace_id",
    "workspaceid",
    "created_by",
    "createdby",
    "role",
    "roles",
}

_TRANSITION_METHODS = ("PATCH", "PUT", "DELETE")


def _singular(segment: str) -> str:
    word = segment.lower()
    if word.endswith("ies") and len(word) > 3:
        return word[:-3] + "y"
    if word.endswith("s") and len(word) > 1:
        return word[:-1]
    return word


def _resource_kind(collection_path: str) -> str | None:
    segments = [part for part in collection_path.split("/") if part and not part.startswith("{")]
    if not segments:
        return None
    return _singular(segments[-1])


def _schema_properties(schema: dict[str, Any]) -> dict[str, dict[str, Any]]:
    if not isinstance(schema, dict):
        return {}
    properties = schema.get("properties")
    if isinstance(properties, dict):
        return {str(k): v if isinstance(v, dict) else {} for k, v in properties.items()}
    return {}


def _synthetic_value(field_schema: dict[str, Any]) -> Any | None:
    """A safe synthetic value for one create-payload field, or None to skip it."""
    if "example" in field_schema:
        return field_schema["example"]
    enum_values = field_schema.get("enum")
    if isinstance(enum_values, list) and enum_values:
        return enum_values[0]
    field_type = str(field_schema.get("type", "")).lower()
    if field_type == "string":
        return "apex-test"
    if field_type == "integer":
        return 1
    if field_type == "number":
        return 1.0
    if field_type == "boolean":
        return False
    if field_type == "array":
        return []
    if field_type == "object":
        return {}
    return None


def build_create_payload(request_body_schema: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Build the minimal safe payload for a create endpoint.

    Only ``required`` fields are sent, with synthetic values; identity
    fields are never included even when required. When the schema names
    no required fields, the payload is an empty object — the safest
    create the spec allows.
    """
    notes: list[str] = []
    properties = _schema_properties(request_body_schema)
    required = request_body_schema.get("required")
    wanted = [str(name) for name in required] if isinstance(required, list) else []
    if not wanted:
        notes.append("no required create fields declared; using an empty object payload")
        return {}, notes
    payload: dict[str, Any] = {}
    for name in wanted:
        if name.lower() in IDENTITY_FIELD_NAMES:
            notes.append(f"identity field '{name}' excluded from create payload")
            continue
        field_schema = properties.get(name, {})
        value = _synthetic_value(field_schema)
        if value is None:
            notes.append(f"no safe synthetic value for required field '{name}'; omitted")
            continue
        payload[name] = value
    return payload, notes


def _transition_field(endpoint: Endpoint) -> tuple[str, dict[str, Any]] | None:
    """Pick the single field a PATCH/PUT transition will change.

    Preference is a field named ``status`` (a genuine state transition),
    then any string/enum field, then any other scalar field. Identity
    fields are never candidates.
    """
    properties = _schema_properties(endpoint.request_body_schema)
    candidates = {
        name: schema for name, schema in properties.items() if name.lower() not in IDENTITY_FIELD_NAMES
    }
    if not candidates:
        return None
    if "status" in candidates:
        return "status", candidates["status"]
    for name, schema in candidates.items():
        if str(schema.get("type", "")).lower() == "string" or isinstance(schema.get("enum"), list):
            return name, schema
    for name, schema in candidates.items():
        if str(schema.get("type", "")).lower() in {"integer", "number", "boolean"}:
            return name, schema
    return None


def _id_field_for(create: Endpoint, kind: str) -> str:
    """The response field that carries a created resource's identifier.

    Read from the create endpoint's 2xx response schema when it names
    one; ``id`` is the default. Only a top-level scalar field is used.
    """
    for response in create.responses:
        if not str(response.status).startswith("2"):
            continue
        properties = _schema_properties(response.json_schema)
        for candidate in ("id", f"{kind}_id", f"{kind}id"):
            if candidate in properties:
                return candidate
    return "id"


def _read_endpoint_for(endpoints: list[Endpoint], collection_path: str) -> Endpoint | None:
    wanted = collection_path.rstrip("/") + "/"
    collection_depth = len([part for part in collection_path.split("/") if part])
    for endpoint in endpoints:
        if endpoint.method.upper() != "GET":
            continue
        params = endpoint.path_parameters()
        if len(params) != 1:
            continue
        parts = [part for part in endpoint.path.split("/") if part]
        if (
            endpoint.path.startswith(wanted)
            and endpoint.path.count("{") == 1
            and len(parts) == collection_depth + 1
        ):
            return endpoint
    return None


def plan_workflows(endpoints: list[Endpoint], config: ScanConfig) -> list[WorkflowPlan]:
    """Plan every executable create → verify → transition → cleanup cycle.

    A collection POST with no path parameters is a create candidate; it
    pairs with the single-resource GET on the same collection path, and
    with the PATCH/PUT/DELETE endpoints on that resource path. Plans
    without a DELETE cleanup endpoint are refused, and transitions
    whose body cannot be built safely are dropped. DELETE is always
    the last transition: it destroys the resource the other transitions
    still need.
    """
    plans: list[WorkflowPlan] = []
    for create in endpoints:
        if create.method.upper() != "POST" or create.path_parameters():
            continue
        collection = create.path.rstrip("/")
        kind = _resource_kind(collection)
        if kind is None:
            continue
        read = _read_endpoint_for(endpoints, collection)
        if read is None:
            continue
        transitions = [
            endpoint
            for endpoint in endpoints
            if endpoint.method.upper() in _TRANSITION_METHODS and endpoint.path == read.path
        ]
        cleanup = next((ep for ep in transitions if ep.method.upper() == "DELETE"), None)
        if cleanup is None:
            continue
        plan_transitions: list[WorkflowTransition] = []
        notes: list[str] = []
        for endpoint in transitions:
            method = endpoint.method.upper()
            if method == "DELETE":
                continue
            picked = _transition_field(endpoint)
            if picked is None:
                notes.append(
                    f"{method} {endpoint.path} dropped: no safe transition field in its schema"
                )
                continue
            field, field_schema = picked
            plan_transitions.append(
                WorkflowTransition(
                    method=method, endpoint=endpoint.path, field=field, field_schema=field_schema
                )
            )
        plan_transitions.append(
            WorkflowTransition(method="DELETE", endpoint=cleanup.path, field=None)
        )
        payload, payload_notes = build_create_payload(create.request_body_schema)
        notes.extend(payload_notes)
        plans.append(
            WorkflowPlan(
                resource_kind=kind,
                create_endpoint=create.path,
                create_method="POST",
                create_payload=payload,
                read_endpoint=read.path,
                transitions=plan_transitions,
                cleanup_endpoint=cleanup.path,
                id_field=_id_field_for(create, kind),
                notes=notes,
            )
        )
    plans.sort(key=lambda p: (p.create_endpoint, p.resource_kind))
    return plans[: config.mutation_max_cycles]
