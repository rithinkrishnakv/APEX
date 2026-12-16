"""BOPLA / mass-assignment verification helpers (V8)."""

from __future__ import annotations

from apex.findings.classifier import classify_bopla, classify_property_exposure
from apex.models.findings import FindingState


def verify_bopla(**kwargs: object) -> tuple[FindingState, str]:
    return classify_bopla(**kwargs)  # type: ignore[arg-type]


def verify_property_exposure(**kwargs: object) -> tuple[FindingState, str]:
    return classify_property_exposure(**kwargs)  # type: ignore[arg-type]
