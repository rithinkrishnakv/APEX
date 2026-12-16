# src/apex/models/findings.py
"""Finding models and states."""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field


class FindingState(str, Enum):
    CONFIRMED = "CONFIRMED"
    LIKELY = "LIKELY"
    UNPROVEN = "UNPROVEN"
    FALSE_POSITIVE = "FALSE_POSITIVE"


class FindingType(str, Enum):
    BOLA = "BOLA"
    BFLA = "BFLA"
    ROLE_BOUNDARY = "ROLE_BOUNDARY"
    TENANT_ISOLATION = "TENANT_ISOLATION"
    WORKFLOW_MUTATION = "WORKFLOW_MUTATION"
    BOPLA = "BOPLA"
    TOKEN_CONFUSION = "TOKEN_CONFUSION"


class OwnershipEvidenceModel(BaseModel):
    owner_field: str | None = None
    owner_value: str | None = None
    matches_session: str | None = None
    confidence: str = "none"
    notes: list[str] = Field(default_factory=list)


class TenantEvidenceModel(BaseModel):
    """Which tenants a response's tenant fields name, relative to the actor."""

    tenant_field: str | None = None
    observed_values: list[str] = Field(default_factory=list)
    foreign_values: list[str] = Field(default_factory=list)
    matches_sessions: list[str] = Field(default_factory=list)
    confidence: str = "none"
    notes: list[str] = Field(default_factory=list)


class WorkflowEvidenceModel(BaseModel):
    """Evidence for a state-transition experiment on a self-created resource.

    ``state_changed`` is judged from the owner's verification read after
    the actor's transition, never from the actor's response alone:
    a 2xx that leaves the resource unchanged proves nothing.
    ``cleanup_status`` records whether the created resource was removed
    afterwards ("deleted", "already_gone", "failed", "not_attempted").
    """

    resource_kind: str = ""
    resource_id: str = ""
    transition: str = ""
    state_changed: bool = False
    cleanup_status: str = "not_attempted"
    notes: list[str] = Field(default_factory=list)


class ProtocolEvidenceModel(BaseModel):
    """Which protocol surface a finding was collected on (V7).

    REST findings leave this at the defaults. A GraphQL finding names
    the operation and its kind so the evidence stands on its own: the
    transport method alone (POST) would say nothing about the
    read-only query that was actually sent.
    """

    protocol: str = "rest"
    operation: str = ""
    operation_kind: str = ""
    notes: list[str] = Field(default_factory=list)


class PropertyEvidenceModel(BaseModel):
    """Evidence for a property-level authorization experiment (V8).

    ``basis`` names why the field was expected to be server-controlled
    (readOnly in schema, absent from the request schema but present in
    the response, or an identity/role/tenant field whose value must
    come from the authenticated session). ``applied`` is judged from
    the owner's verification read, never the write response alone.
    Submitted/observed values are synthetic or session-identity values
    chosen by APEX, never copied credentials.
    """

    field: str = ""
    category: str = ""
    mode: str = ""  # create | update | exposure
    basis: list[str] = Field(default_factory=list)
    submitted_value: str | None = None
    baseline_value: str | None = None
    observed_value: str | None = None
    applied: bool = False
    cleanup_status: str = "not_attempted"
    notes: list[str] = Field(default_factory=list)


class TokenEvidenceModel(BaseModel):
    """Evidence for a token/session confusion experiment (V9).

    Only credential *metadata* is recorded: mechanism names, a short
    SHA-256 fingerprint, and unverified JWT claims (iss/aud/exp).
    Credential values themselves never enter a finding.
    """

    experiment: str = ""
    mechanisms: list[str] = Field(default_factory=list)
    fingerprint: str = ""
    issuer: str | None = None
    audience: str | None = None
    expires_at: int | None = None
    resolved_session: str | None = None
    notes: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    finding_id: str
    type: FindingType = FindingType.BOLA
    state: FindingState
    endpoint: str
    method: str
    resource_kind: str
    resource_value: str
    owner_session: str
    test_session: str
    expected: str = "Authorization denied"
    observed: str = ""
    sensitive_fields: list[str] = Field(default_factory=list)
    reproduction_success: int = 0
    reproduction_total: int = 0
    ownership: OwnershipEvidenceModel = Field(default_factory=OwnershipEvidenceModel)
    tenant: TenantEvidenceModel = Field(default_factory=TenantEvidenceModel)
    workflow: WorkflowEvidenceModel = Field(default_factory=WorkflowEvidenceModel)
    protocol: ProtocolEvidenceModel = Field(default_factory=ProtocolEvidenceModel)
    property: PropertyEvidenceModel = Field(default_factory=PropertyEvidenceModel)
    token: TokenEvidenceModel = Field(default_factory=TokenEvidenceModel)
    evidence_dir: str | None = None
    reason: str = ""

    def summary_line(self) -> str:
        return (
            f"[{self.state.value}] {self.type.value} {self.method} {self.endpoint} "
            f"resource={self.resource_value} owner={self.owner_session} actor={self.test_session}"
        )
