# src/apex/verification/workflow.py
"""Workflow/state-mutation verification helpers."""

from __future__ import annotations

from apex.findings.classifier import classify_workflow_mutation
from apex.models.findings import FindingState


def verify_workflow_mutation(
    create_status: int,
    test_statuses: list[int],
    state_changed: bool,
    transition: str,
) -> tuple[FindingState, str]:
    """Evaluate whether a state transition on a self-created resource is evidenced.

    ``state_changed`` comes from the owner's verification read after the
    actor's transition, never from the actor's response alone.
    """
    return classify_workflow_mutation(
        create_status=create_status,
        test_statuses=test_statuses,
        state_changed=state_changed,
        transition=transition,
    )
