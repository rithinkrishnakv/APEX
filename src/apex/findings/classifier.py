"""Deterministic finding classification rules."""

from __future__ import annotations

from apex.models.findings import FindingState, OwnershipEvidenceModel


def classify_bola(
    *,
    original_status: int,
    test_statuses: list[int],
    ownership: OwnershipEvidenceModel,
    body_accessed: bool,
) -> tuple[FindingState, str]:
    """Classify an authorization experiment without relying on probabilities.

    A confirmation requires a successful original request, repeatable access from
    the second session, and high-confidence ownership evidence for session A.
    """
    if original_status < 200 or original_status >= 300:
        return FindingState.FALSE_POSITIVE, "owner-session request did not return a successful response"
    successes = sum(200 <= status < 300 for status in test_statuses)
    if not body_accessed or successes == 0:
        return FindingState.FALSE_POSITIVE, "test session was denied or received no accessible response"
    if ownership.confidence == "high" and ownership.matches_session:
        if successes == len(test_statuses):
            return FindingState.CONFIRMED, "cross-session access was reproducible and ownership is established"
        return FindingState.LIKELY, "cross-session access observed but was not reproducible on every replay"
    return FindingState.UNPROVEN, "cross-session access observed, but resource ownership is not established"
