"""GraphQL object-access verification helpers (V7)."""

from __future__ import annotations

from apex.diff.compare import DiffResult
from apex.findings.classifier import classify_graphql_access
from apex.models.findings import FindingState, OwnershipEvidenceModel


def verify_graphql_access(
    owner_accessed: bool,
    actor_accessed: list[bool],
    ownership: OwnershipEvidenceModel,
    diff: DiffResult,
) -> tuple[FindingState, str]:
    """Evaluate whether a GraphQL replay is an evidenced BOLA finding.

    ``body_accessed`` mirrors the REST BOLA rule: the actor's payload
    must demonstrably be the owner's representation (equal normalized
    body, equal structure, or shared sensitive fields), on top of the
    field actually delivering data. An actor payload that is some
    other object entirely proves nothing about this resource.
    """
    body_accessed = bool(diff.structure_equal or diff.shared_sensitive or diff.body_equal)
    return classify_graphql_access(
        owner_accessed=owner_accessed,
        actor_accessed=actor_accessed,
        ownership=ownership,
        body_accessed=body_accessed,
    )
