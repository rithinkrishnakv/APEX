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


def classify_bfla(
    *,
    baseline_status: int | None,
    test_statuses: list[int],
    body_accessed: bool,
    body_matches_baseline: bool,
    structure_matches_baseline: bool,
    expectation: str,
) -> tuple[FindingState, str]:
    """Classify a function-level (BFLA) cross-session replay.

    A confirmation requires all three of: a successful response from the
    privileged baseline session, reproducible access by a session whose
    role expectation is UNPRIVILEGED, and a normalized body equivalent to
    the baseline's — the function-level analogue of accessing precisely
    the object the owner session retrieved. A status code alone, or
    access without a baseline to compare against, never confirms.
    """
    if expectation == "PRIVILEGED":
        return FindingState.FALSE_POSITIVE, "session is inside the role boundary for this function"
    successes = sum(200 <= status < 300 for status in test_statuses)
    if successes == 0:
        return FindingState.FALSE_POSITIVE, "test session was denied on every replay"
    if expectation == "UNKNOWN":
        if body_accessed:
            return (
                FindingState.UNPROVEN,
                "function access observed, but the session's role expectation is not established",
            )
        return FindingState.FALSE_POSITIVE, "test session received no accessible response"
    # Expectation is UNPRIVILEGED from here on. ``baseline_status`` is None
    # when no session was expected to be privileged, so the reference
    # response came from an ordinary session and cannot establish what the
    # function is supposed to return to an authorized caller.
    if baseline_status is None:
        if body_accessed:
            return (
                FindingState.LIKELY,
                "session outside the role boundary invoked the function, but no privileged "
                "baseline session was configured to establish the expected response",
            )
        return FindingState.FALSE_POSITIVE, "test session received no accessible response"
    if baseline_status < 200 or baseline_status >= 300:
        return (
            FindingState.FALSE_POSITIVE,
            "privileged baseline session did not succeed; the expected function response cannot be established",
        )
    if not body_accessed:
        return FindingState.FALSE_POSITIVE, "test session received no accessible response"
    if successes == len(test_statuses) and body_matches_baseline:
        return (
            FindingState.CONFIRMED,
            "session outside the role boundary reproducibly invoked the privileged "
            "function and received the baseline response",
        )
    if successes == len(test_statuses) and structure_matches_baseline:
        return (
            FindingState.LIKELY,
            "session outside the role boundary invoked the function on every replay and "
            "received the baseline response structure, but the body values differ",
        )
    return (
        FindingState.LIKELY,
        "session outside the role boundary invoked the function, but access was not "
        "reproducible on every replay or the response diverged from the baseline",
    )


def classify_role_boundary(
    *,
    test_statuses: list[int],
    body_accessed: bool,
    ownership: OwnershipEvidenceModel,
    expectation: str,
    actor_session: str,
) -> tuple[FindingState, str]:
    """Classify a role-boundary contradiction from response ownership evidence.

    The contradiction is specific: a session received a representation
    whose owner fields name a *different* session's identity, while the
    expectation matrix places the actor outside the function's role
    boundary. A privileged actor receiving cross-identity data is the
    boundary working as configured, not a violation of it.
    """
    successes = sum(200 <= status < 300 for status in test_statuses)
    if not body_accessed or successes == 0:
        return FindingState.FALSE_POSITIVE, "test session was denied or received no accessible response"
    if ownership.matches_session is None or ownership.matches_session == actor_session:
        return (
            FindingState.FALSE_POSITIVE,
            "response ownership evidence does not name a session other than the actor",
        )
    if expectation == "PRIVILEGED":
        return (
            FindingState.FALSE_POSITIVE,
            "actor is inside the role boundary; cross-identity data is expected for this function",
        )
    if expectation == "UNKNOWN":
        return (
            FindingState.UNPROVEN,
            "response ownership evidence names another session, but the actor's role "
            "expectation is not established",
        )
    if successes == len(test_statuses):
        return (
            FindingState.CONFIRMED,
            f"session outside the role boundary reproducibly received data whose ownership "
            f"evidence names session '{ownership.matches_session}'",
        )
    return (
        FindingState.LIKELY,
        f"session outside the role boundary received data whose ownership evidence names "
        f"session '{ownership.matches_session}', but not on every replay",
    )
