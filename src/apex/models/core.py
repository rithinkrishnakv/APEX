# src/apex/models/core.py
"""Core data models shared across the engine."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


class ParamLocation(str, Enum):
    PATH = "path"
    QUERY = "query"
    HEADER = "header"
    COOKIE = "cookie"


class ImpactClass(str, Enum):
    READ_ONLY = "READ_ONLY"
    LOW_IMPACT = "LOW_IMPACT"
    STATE_CHANGING = "STATE_CHANGING"
    DESTRUCTIVE = "DESTRUCTIVE"


class Identity(BaseModel):
    """Researcher-supplied identity metadata for a session."""

    label: str = ""
    user_id: str | None = None
    tenant_id: str | None = None
    account_id: str | None = None
    role: str | None = None
    # V9: researcher-declared token expectations. A supplied token whose
    # iss/aud differs and is still accepted is confusion evidence.
    expected_issuer: str | None = None
    expected_audience: str | None = None

    def as_owner_values(self) -> dict[str, str]:
        """Return a mapping of owner-field hints to this identity's values."""
        out: dict[str, str] = {}
        if self.user_id is not None:
            out["user_id"] = str(self.user_id)
        if self.account_id is not None:
            out["account_id"] = str(self.account_id)
        if self.tenant_id is not None:
            out["tenant_id"] = str(self.tenant_id)
        return out


class SessionSpec(BaseModel):
    """On-disk session definition (credentials + identity + known resources)."""

    model_config = ConfigDict(populate_by_name=True)

    name: str
    base_url: str
    headers: dict[str, str] = Field(default_factory=dict)
    cookies: dict[str, str] = Field(default_factory=dict)
    identity: Identity = Field(default_factory=Identity)
    known_resources: dict[str, list[str]] = Field(default_factory=dict)

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("session name must not be empty")
        return v.strip()

    @field_validator("base_url")
    @classmethod
    def _base_url(cls, v: str) -> str:
        from urllib.parse import urlparse
        parsed = urlparse(v)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("base_url must be an http(s) URL with a host")
        if parsed.username or parsed.password:
            raise ValueError("base_url must not embed credentials; use session headers")
        return v.rstrip("/")


class Parameter(BaseModel):
    name: str
    location: ParamLocation
    required: bool = False
    json_schema: dict[str, Any] = Field(default_factory=dict)
    description: str | None = None


class ResponseSpec(BaseModel):
    status: str
    content_type: str | None = None
    json_schema: dict[str, Any] = Field(default_factory=dict)


class Endpoint(BaseModel):
    path: str
    method: str
    operation_id: str | None = None
    summary: str | None = None
    tags: list[str] = Field(default_factory=list)
    parameters: list[Parameter] = Field(default_factory=list)
    request_body_schema: dict[str, Any] = Field(default_factory=dict)
    responses: list[ResponseSpec] = Field(default_factory=list)
    security: list[dict[str, list[str]]] = Field(default_factory=list)

    def path_parameters(self) -> list[Parameter]:
        return [p for p in self.parameters if p.location == ParamLocation.PATH]


class SurfaceCandidate(BaseModel):
    endpoint: Endpoint
    score: int
    reasons: list[str] = Field(default_factory=list)
    identifier_params: list[Parameter] = Field(default_factory=list)
    impact: ImpactClass = ImpactClass.READ_ONLY


class FunctionCandidate(BaseModel):
    """A function-level (non-resource) endpoint with privilege evidence.

    Function-level endpoints invoke an operation — administration, export,
    moderation — rather than retrieving a single identified resource. The
    signals are the deterministic evidence APEX found in the specification;
    they say nothing about how the live API behaves.
    """

    endpoint: Endpoint
    signals: list[str] = Field(default_factory=list)
    scopes: list[str] = Field(default_factory=list)
    requires_resource: bool = False


class ResourceRef(BaseModel):
    """A concrete resource identifier observed or known to belong to a session."""

    kind: str
    value: str
    location: str = "known"
    owner_session: str
    evidence: str = ""

    def key(self) -> tuple[str, str]:
        return (self.kind, self.value)


class WorkflowTransition(BaseModel):
    """One state-changing step of a workflow plan, testable against a created resource.

    ``field`` names the single body field the transition changes (PATCH/PUT);
    DELETE transitions carry no field. The replacement value is chosen at
    execution time from the resource's observed state, never from a guess.
    """

    method: str
    endpoint: str
    field: str | None = None
    field_schema: dict[str, Any] = Field(default_factory=dict)


class WorkflowPlan(BaseModel):
    """A create → verify → transition → cleanup cycle planned from the spec.

    The plan is computed before any request is sent (dry-run planning):
    it names the collection create endpoint, the single-resource read
    endpoint used to verify ownership and state, the transitions to test,
    and the DELETE endpoint used to clean the resource up afterwards.
    A plan is only built when a cleanup endpoint exists — a workflow
    APEX cannot clean up is never executed.
    """

    resource_kind: str
    create_endpoint: str
    create_method: str = "POST"
    create_payload: dict[str, Any] = Field(default_factory=dict)
    read_endpoint: str
    transitions: list[WorkflowTransition] = Field(default_factory=list)
    cleanup_endpoint: str
    id_field: str = "id"
    notes: list[str] = Field(default_factory=list)

    def describe(self) -> str:
        steps = " -> ".join(
            [f"{self.create_method} {self.create_endpoint}", f"GET {self.read_endpoint}"]
            + [
                f"{t.method} {t.endpoint}" + (f" ({t.field})" if t.field else "")
                for t in self.transitions
            ]
            + [f"DELETE {self.cleanup_endpoint} (cleanup)"]
        )
        return f"[{self.resource_kind}] {steps}"


class CreatedResource(BaseModel):
    """A resource this scan created, tracked so cleanup stays own-resources-only."""

    kind: str
    value: str
    owner_session: str
    cleanup_endpoint: str

    def key(self) -> tuple[str, str]:
        return (self.kind, self.value)


class NormalizedResponse(BaseModel):
    request_url: str
    status: int
    headers: dict[str, str] = Field(default_factory=dict)
    content_type: str | None = None
    text: str = ""
    json_body: Any | None = None
    truncated: bool = False
    error: str | None = None


class PreparedRequest(BaseModel):
    """A request ready for execution, with no expectation that it is safe to log."""

    method: str
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    params: dict[str, str] = Field(default_factory=dict)
    json_body: Any | None = None


class MutationRecord(BaseModel):
    """Exactly what was changed between an original and mutated request."""

    kind: str
    location: str
    field: str
    before: str | None = None
    after: str | None = None
    note: str = ""

    def describe(self) -> str:
        if self.kind == "auth-context":
            return f"authentication context: {self.before} -> {self.after}"
        return f"{self.location}.{self.field}: {self.before} -> {self.after}"
