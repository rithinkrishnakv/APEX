"""Token/session confusion verification helper (V9)."""
from __future__ import annotations

from apex.findings.classifier import classify_token_confusion
from apex.models.findings import FindingState


def verify_token_confusion(**kwargs: object) -> tuple[FindingState, str]:
    return classify_token_confusion(**kwargs)  # type: ignore[arg-type]
