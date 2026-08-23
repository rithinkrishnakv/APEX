"""BOLA verification helpers."""

from __future__ import annotations

from apex.diff.compare import DiffResult
from apex.findings.classifier import classify_bola
from apex.models.findings import FindingState, OwnershipEvidenceModel


def verify_bola(
    original_status: int,
    test_statuses: list[int],
    ownership: OwnershipEvidenceModel,
    diff: DiffResult,
) -> tuple[FindingState, str]:
    """Evaluate whether a cross-session replay is an evidenced BOLA finding."""
    # A 2xx response is only meaningful when it exposes a representation rather
    # than an empty response. Equal normalized bodies are valid evidence: session
    # B has accessed precisely the object retrieved by session A.
    body_accessed = bool(diff.structure_equal or diff.shared_sensitive or diff.body_equal)
    return classify_bola(
        original_status=original_status,
        test_statuses=test_statuses,
        ownership=ownership,
        body_accessed=body_accessed,
    )
