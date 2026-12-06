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


class OwnershipEvidenceModel(BaseModel):
    owner_field: str | None = None
    owner_value: str | None = None
    matches_session: str | None = None
    confidence: str = "none"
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
    evidence_dir: str | None = None
    reason: str = ""

    def summary_line(self) -> str:
        return (
            f"[{self.state.value}] {self.type.value} {self.method} {self.endpoint} "
            f"resource={self.resource_value} owner={self.owner_session} actor={self.test_session}"
        )
