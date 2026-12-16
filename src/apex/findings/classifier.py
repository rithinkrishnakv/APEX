"""Deterministic finding classification rules."""

from __future__ import annotations

from apex.models.findings import FindingState, OwnershipEvidenceModel, TenantEvidenceModel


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


def classify_workflow_mutation(
    *,
    create_status: int,
    test_statuses: list[int],
    state_changed: bool,
    transition: str,
) -> tuple[FindingState, str]:
    """Classify a state-transition experiment on a self-created resource.

    A confirmation requires all three of: the owner session created the
    resource, a session other than the owner reproducibly invoked the
    transition, and the owner's verification read afterwards shows the
    state actually changed. A 2xx from the actor that leaves the
    resource unchanged is UNPROVEN — the server may have accepted the
    request without applying it, and a status code alone proves nothing
    about state. A denied actor is not a finding.
    """
    if create_status < 200 or create_status >= 300:
        return (
            FindingState.FALSE_POSITIVE,
            "owner session could not create the resource; the workflow cannot be tested",
        )
    successes = sum(200 <= status < 300 for status in test_statuses)
    if successes == 0:
        return (
            FindingState.FALSE_POSITIVE,
            f"actor session was denied the {transition} transition on every replay",
        )
    if not state_changed:
        return (
            FindingState.UNPROVEN,
            f"actor session received success for {transition}, but the owner's "
            "verification read shows the resource state did not change",
        )
    if successes == len(test_statuses):
        return (
            FindingState.CONFIRMED,
            f"session other than the owner reproducibly applied {transition} to the "
            "owner's resource and the owner's verification read confirms the change",
        )
    return (
        FindingState.LIKELY,
        f"session other than the owner applied {transition} to the owner's resource "
        "and the change is confirmed, but not on every replay",
    )


def classify_tenant_isolation(
    *,
    owner_status: int,
    test_statuses: list[int],
    body_accessed: bool,
    body_matches_owner: bool,
    tenant_evidence: TenantEvidenceModel,
    actor_tenant: str | None,
    owner_tenant: str | None,
) -> tuple[FindingState, str]:
    """Classify a cross-tenant resource experiment.

    A confirmation requires a successful owner request, reproducible
    access by a session of a different declared tenant, and response
    tenant fields naming a foreign tenant — the leak is visible in what
    the actor received, not in a status code. Cross-tenant access to an
    identical representation without any tenant fields is UNPROVEN: the
    access is observed, but nothing in the response ties the data to a
    tenant. A response whose tenant fields name only the actor's own
    tenant is the isolation boundary working, not a violation of it.
    """
    if not owner_tenant or not actor_tenant:
        return (
            FindingState.FALSE_POSITIVE,
            "tenant boundary cannot be established; a session declares no tenant_id",
        )
    if owner_tenant == actor_tenant:
        return (
            FindingState.FALSE_POSITIVE,
            "sessions belong to the same tenant; no cross-tenant boundary is crossed",
        )
    if owner_status < 200 or owner_status >= 300:
        return (
            FindingState.FALSE_POSITIVE,
            "owner-session request did not return a successful response",
        )
    successes = sum(200 <= status < 300 for status in test_statuses)
    if not body_accessed or successes == 0:
        return (
            FindingState.FALSE_POSITIVE,
            "test session was denied or received no accessible response",
        )
    if tenant_evidence.foreign_values:
        names_owner = owner_tenant in tenant_evidence.foreign_values
        detail = "naming the owner's tenant" if names_owner else "naming another tenant"
        if tenant_evidence.confidence == "high":
            if successes == len(test_statuses):
                return (
                    FindingState.CONFIRMED,
                    f"session in another tenant reproducibly received data carrying tenant "
                    f"fields {detail}",
                )
            return (
                FindingState.LIKELY,
                f"session in another tenant received data carrying tenant fields {detail}, "
                f"but not on every replay",
            )
        return (
            FindingState.UNPROVEN,
            "response carries tenant fields naming no configured session; tenant "
            "attribution is not established",
        )
    if not tenant_evidence.observed_values:
        if body_matches_owner:
            return (
                FindingState.UNPROVEN,
                "cross-tenant access observed, but the response carries no tenant fields "
                "tying the data to a tenant",
            )
        return (
            FindingState.FALSE_POSITIVE,
            "test session received no representation matching the owner's resource and "
            "no tenant evidence",
        )
    return (
        FindingState.FALSE_POSITIVE,
        "response tenant fields name only the actor's own tenant",
    )


def classify_graphql_access(
    *,
    owner_accessed: bool,
    actor_accessed: list[bool],
    ownership: OwnershipEvidenceModel,
    body_accessed: bool,
) -> tuple[FindingState, str]:
    """Classify a GraphQL object-access replay (V7).

    The BOLA standard, restated for GraphQL evidence: access means the
    response actually delivered the field's ``data`` payload — an HTTP
    200 carrying ``data: {field: null}`` and an ``errors`` array is a
    denial, and a status code alone never confirms anything.
    Confirmation still requires reproducible actor access plus
    high-confidence ownership evidence tying the object to the owner
    session.
    """
    if not owner_accessed:
        return (
            FindingState.FALSE_POSITIVE,
            "owner-session GraphQL query did not return the field's data payload",
        )
    successes = sum(actor_accessed)
    if not body_accessed or successes == 0:
        return (
            FindingState.FALSE_POSITIVE,
            "test session was denied or received no data payload for the field",
        )
    if ownership.confidence == "high" and ownership.matches_session:
        if successes == len(actor_accessed):
            return (
                FindingState.CONFIRMED,
                "cross-session GraphQL access was reproducible and ownership is established",
            )
        return (
            FindingState.LIKELY,
            "cross-session GraphQL access observed but was not reproducible on every replay",
        )
    return (
        FindingState.UNPROVEN,
        "cross-session GraphQL access observed, but resource ownership is not established",
    )


def classify_bopla(
    *,
    create_or_baseline_status: int,
    test_statuses: list[int],
    applied: bool,
    basis: list[str],
    field: str,
) -> tuple[FindingState, str]:
    """Classify a mass-assignment experiment on a self-created resource.

    Confirmation requires a server-controlled expectation (``basis``),
    reproducible write success, and the owner's verification read
    showing the protected property actually took the submitted value.
    A 2xx that leaves the property unchanged is the boundary working
    (the field was ignored), not a finding; a denied write likewise.
    """
    if create_or_baseline_status < 200 or create_or_baseline_status >= 300:
        return FindingState.FALSE_POSITIVE, "baseline resource could not be established"
    successes = sum(200 <= s < 300 for s in test_statuses)
    if successes == 0:
        return FindingState.FALSE_POSITIVE, f"write of protected property '{field}' was denied"
    if not applied:
        return (
            FindingState.FALSE_POSITIVE,
            f"protected property '{field}' was not applied; the server ignored or "
            "overwrote the client-supplied value",
        )
    if not basis:
        return (
            FindingState.UNPROVEN,
            f"property '{field}' took the client-supplied value, but no "
            "server-controlled expectation is established",
        )
    if successes == len(test_statuses):
        return (
            FindingState.CONFIRMED,
            f"client-supplied protected property '{field}' was reproducibly applied "
            "to a self-created resource and confirmed by the owner's verification read",
        )
    return (
        FindingState.LIKELY,
        f"client-supplied protected property '{field}' was applied and confirmed, "
        "but not on every replay",
    )


def classify_property_exposure(
    *, field: str, present: bool, reproducible: bool
) -> tuple[FindingState, str]:
    """Credential-like fields in a representation are evidence, not proof.

    Some APIs legitimately return a token to its owner once; APEX never
    confirms exposure from presence alone.
    """
    if not present:
        return FindingState.FALSE_POSITIVE, f"credential-like property '{field}' not exposed"
    if reproducible:
        return (
            FindingState.LIKELY,
            f"credential-like property '{field}' is reproducibly present in the "
            "resource representation; review whether any client should receive it",
        )
    return (
        FindingState.UNPROVEN,
        f"credential-like property '{field}' appeared once in the representation",
    )


def classify_token_confusion(
    *, experiment: str, accepted: bool, reproducible: bool, declared_expectation: bool
) -> tuple[FindingState, str]:
    """Token confusion is confirmed only against a declared expectation.

    An expired token, or one whose iss/aud contradicts the researcher's
    declared expectation, still resolving to the session identity is a
    confirmation. Credential-precedence ambiguity (mixed own
    credentials resolving to the cookie identity) is LIKELY evidence:
    some stacks document cookie precedence, so a human must judge.
    """
    if not accepted:
        return FindingState.FALSE_POSITIVE, f"{experiment}: credential was not accepted"
    if experiment in {"expired-token", "issuer-mismatch", "audience-mismatch",
                      "unauthenticated-identity"}:
        if reproducible:
            return (FindingState.CONFIRMED,
                    f"{experiment}: credential reproducibly resolved to a session identity")
        return FindingState.LIKELY, f"{experiment}: credential resolved to a session identity once"
    if experiment == "mixed-credentials":
        return (FindingState.LIKELY,
                "mixed own credentials resolved to the cookie identity, not the "
                "header identity; credential precedence is ambiguous")
    if experiment == "subject-mismatch":
        return (FindingState.LIKELY,
                "token subject does not match the declared session identity, yet the "
                "response resolves to the token subject")
    if not declared_expectation:
        return FindingState.UNPROVEN, f"{experiment}: accepted, but no declared expectation"
    return FindingState.LIKELY, f"{experiment}: credential accepted contrary to expectation"
