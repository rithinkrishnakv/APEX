"""BFLA and role-boundary verification helpers."""

from __future__ import annotations

from apex.diff.compare import DiffResult
from apex.findings.classifier import classify_bfla, classify_role_boundary
from apex.models.findings import FindingState, OwnershipEvidenceModel


def _body_accessed(diff: DiffResult | None) -> bool:
    # Mirrors the BOLA rule: a 2xx response is only meaningful when it
    # exposes a representation rather than an empty response.
    return bool(diff and (diff.structure_equal or diff.shared_sensitive or diff.body_equal))


def verify_bfla(
    baseline_status: int | None,
    test_statuses: list[int],
    diff: DiffResult | None,
    expectation: str,
) -> tuple[FindingState, str]:
    """Evaluate whether a cross-session function replay is an evidenced BFLA finding.

    ``diff`` compares the actor's first response against the reference
    (privileged baseline, when one is configured) response. Without a
    reference response there is nothing to diff, and classification caps
    below CONFIRMED by construction.
    """
    return classify_bfla(
        baseline_status=baseline_status,
        test_statuses=test_statuses,
        body_accessed=_body_accessed(diff),
        body_matches_baseline=bool(diff and diff.body_equal),
        structure_matches_baseline=bool(diff and diff.structure_equal),
        expectation=expectation,
    )


def verify_role_boundary(
    test_statuses: list[int],
    ownership: OwnershipEvidenceModel,
    body_accessed: bool,
    expectation: str,
    actor_session: str,
) -> tuple[FindingState, str]:
    """Evaluate whether response ownership evidence contradicts the role matrix.

    Unlike BFLA, ``body_accessed`` is judged on the actor's own response:
    the contradiction lives in what the actor received, whether or not it
    resembles the baseline's representation of the same function.
    """
    return classify_role_boundary(
        test_statuses=test_statuses,
        body_accessed=body_accessed,
        ownership=ownership,
        expectation=expectation,
        actor_session=actor_session,
    )
