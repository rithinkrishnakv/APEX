"""Property-level authorization (BOPLA) candidate planning (V8).

Candidates are derived deterministically from the spec before any
request: a protected field (identity, role, tenant, privilege, money,
verification) that is ``readOnly``, absent from a write schema but
present in the response schema, or an identity/role/tenant field whose
value must come from the authenticated session rather than the client.
Fields the schema declares plainly writable with no protected meaning
are never candidates — that is the API working as documented, and
testing them would manufacture false positives.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from apex.config.settings import ScanConfig
from apex.discovery.workflows import IDENTITY_FIELD_NAMES, plan_workflows
from apex.models.core import Endpoint, SessionSpec, WorkflowPlan

PROTECTED_CATEGORIES: dict[str, set[str]] = {
    "identity": IDENTITY_FIELD_NAMES,
    "role": {"role", "roles", "user_role", "account_role", "is_admin", "isadmin",
             "admin", "is_superuser", "superuser", "permissions", "scopes",
             "privilege", "privileges", "access_level", "accesslevel"},
    "tenant": {"tenant_id", "tenantid", "organization_id", "organizationid",
               "org_id", "orgid", "workspace_id", "workspaceid"},
    "verification": {"verified", "is_verified", "isverified", "email_verified",
                     "approved", "is_approved"},
    "money": {"balance", "credit", "credits", "price", "total", "amount_due",
              "discount", "discount_percent", "is_paid", "paid"},
}
CREDENTIAL_FIELDS = {"password", "password_hash", "secret", "token", "access_token",
                     "refresh_token", "api_key", "apikey", "private_key", "ssn"}


def protected_category(field: str) -> str | None:
    low = field.lower()
    # Role/tenant names also appear in the identity set; the more
    # specific category wins so submitted values are derived correctly.
    for category in ("role", "tenant", "identity", "verification", "money"):
        names = PROTECTED_CATEGORIES[category]
        if low in names:
            return category
    return None


class PropertyCandidate(BaseModel):
    plan: WorkflowPlan
    field: str
    category: str
    mode: str  # create | update
    endpoint: str
    method: str
    field_schema: dict[str, Any] = Field(default_factory=dict)
    basis: list[str] = Field(default_factory=list)


def _props(schema: dict[str, Any]) -> dict[str, dict[str, Any]]:
    raw = schema.get("properties") if isinstance(schema, dict) else None
    if not isinstance(raw, dict):
        return {}
    return {str(k): v if isinstance(v, dict) else {} for k, v in raw.items()}


def _response_props(endpoint: Endpoint) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for response in endpoint.responses:
        if str(response.status).startswith("2"):
            out.update(_props(response.json_schema))
    return out


def _candidates_for_write(
    plan: WorkflowPlan, write: Endpoint, read: Endpoint, mode: str
) -> list[PropertyCandidate]:
    request_props = _props(write.request_body_schema)
    response_props = {**_response_props(write), **_response_props(read)}
    fields = sorted(set(request_props) | set(response_props))
    out: list[PropertyCandidate] = []
    for field in fields:
        category = protected_category(field)
        if category is None:
            continue
        schema = request_props.get(field) or response_props.get(field) or {}
        basis: list[str] = []
        if schema.get("readOnly") is True:
            basis.append("field is declared readOnly in the schema")
        if field not in request_props and field in response_props:
            basis.append("field is absent from the request schema but present in the response")
        if category in {"identity", "role", "tenant"}:
            basis.append(f"{category} value must come from the authenticated session")
        if not basis:
            continue
        out.append(PropertyCandidate(
            plan=plan, field=field, category=category, mode=mode,
            endpoint=write.path, method=write.method.upper(),
            field_schema=schema, basis=basis,
        ))
    return out


def plan_property_tests(
    endpoints: list[Endpoint], config: ScanConfig
) -> list[PropertyCandidate]:
    """Plan BOPLA experiments on resources a workflow plan can clean up.

    Reusing workflow plans is the safety boundary: a property test only
    runs where APEX can create its own resource, verify ownership, and
    delete it afterwards. No cleanup endpoint, no experiment.
    """
    lookup = {(ep.method.upper(), ep.path): ep for ep in endpoints}
    candidates: list[PropertyCandidate] = []
    for plan in plan_workflows(endpoints, config):
        create = lookup.get(("POST", plan.create_endpoint))
        read = lookup.get(("GET", plan.read_endpoint))
        if create is None or read is None:
            continue
        candidates.extend(_candidates_for_write(plan, create, read, "create"))
        for transition in plan.transitions:
            if transition.method.upper() != "PATCH":  # PUT replaces the whole resource; skipped for safety
                continue
            write = lookup.get((transition.method.upper(), transition.endpoint))
            if write is not None:
                candidates.extend(_candidates_for_write(plan, write, read, "update"))
    candidates.sort(key=lambda c: (c.endpoint, c.mode, c.field))
    return candidates[: config.property_max_candidates]


def submitted_value(
    candidate: PropertyCandidate, owner: SessionSpec, sessions: list[SessionSpec],
    config: ScanConfig, baseline: Any,
) -> Any | None:
    """A distinctive, reversible value the owner should not be able to set.

    Identity/tenant values come from another configured session (explicit
    evidence, never invented identifiers for real people); role values
    are a privileged role the owner does not hold. Returns None when no
    safe distinguishing value exists — the candidate is then skipped.
    """
    field = candidate.field.lower()
    others = [s for s in sessions if s.name != owner.name]
    if candidate.category == "identity":
        for other in others:
            values = other.identity.as_owner_values()
            for key in ("user_id", "account_id"):
                if (key in field or field in {"owner_id", "ownerid", "created_by", "createdby"}) and values.get(key) and str(values[key]) != str(baseline):
                    return values[key]
        return None
    if candidate.category == "tenant":
        for other in others:
            tenant = other.identity.tenant_id
            if tenant and str(tenant) != str(baseline):
                return tenant
        return None
    if candidate.category == "role":
        if field in {"is_admin", "isadmin", "admin", "is_superuser", "superuser"}:
            return True if baseline is not True else None
        if field in {"permissions", "scopes", "privileges"}:
            return ["apex-property-test"]
        owner_role = (owner.identity.role or "").lower()
        for role in config.privileged_roles:
            if role.lower() != owner_role and str(baseline).lower() != role.lower():
                return role
        return None
    if candidate.category == "verification":
        return True if baseline is not True else None
    if candidate.category == "money":
        if field in {"is_paid", "paid"}:
            return True if baseline is not True else None
        return 999999 if baseline != 999999 else None
    return None
