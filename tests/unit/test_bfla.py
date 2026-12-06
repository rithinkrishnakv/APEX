from apex.diff.compare import DiffResult
from apex.findings.classifier import classify_bfla, classify_role_boundary
from apex.models.findings import FindingState, OwnershipEvidenceModel
from apex.verification.bfla import verify_bfla, verify_role_boundary


def _diff(structure: bool = False, body: bool = False, sensitive: list[str] | None = None) -> DiffResult:
    return DiffResult(
        status_equal=True, body_equal=body, structure_equal=structure,
        shared_sensitive=sensitive or [], notes=[],
    )


def test_bfla_confirmed_needs_baseline_reproducibility_and_body_match():
    state, _ = classify_bfla(
        baseline_status=200, test_statuses=[200, 200, 200], body_accessed=True,
        body_matches_baseline=True, structure_matches_baseline=True, expectation="UNPRIVILEGED",
    )
    assert state == FindingState.CONFIRMED


def test_bfla_without_privileged_baseline_caps_at_likely():
    """Cross-session equality between two unprivileged sessions shows the
    function is not role-gated between them, but without a privileged
    baseline the expected response is unestablished — never CONFIRMED."""
    state, _ = classify_bfla(
        baseline_status=None, test_statuses=[200, 200], body_accessed=True,
        body_matches_baseline=True, structure_matches_baseline=True, expectation="UNPRIVILEGED",
    )
    assert state == FindingState.LIKELY


def test_bfla_failed_baseline_is_not_a_finding():
    state, _ = classify_bfla(
        baseline_status=403, test_statuses=[200], body_accessed=True,
        body_matches_baseline=False, structure_matches_baseline=False, expectation="UNPRIVILEGED",
    )
    assert state == FindingState.FALSE_POSITIVE


def test_bfla_denied_actor_is_not_a_finding():
    state, _ = classify_bfla(
        baseline_status=200, test_statuses=[403, 403], body_accessed=False,
        body_matches_baseline=False, structure_matches_baseline=False, expectation="UNPRIVILEGED",
    )
    assert state == FindingState.FALSE_POSITIVE


def test_bfla_unknown_expectation_is_unproven_not_confirmed():
    state, _ = classify_bfla(
        baseline_status=200, test_statuses=[200], body_accessed=True,
        body_matches_baseline=True, structure_matches_baseline=True, expectation="UNKNOWN",
    )
    assert state == FindingState.UNPROVEN


def test_bfla_structure_only_match_is_likely():
    state, _ = classify_bfla(
        baseline_status=200, test_statuses=[200, 200], body_accessed=True,
        body_matches_baseline=False, structure_matches_baseline=True, expectation="UNPRIVILEGED",
    )
    assert state == FindingState.LIKELY


def test_role_boundary_confirmed_when_other_session_owns_the_data():
    ownership = OwnershipEvidenceModel(
        owner_field="owner_id", owner_value="carol", matches_session="admin", confidence="high"
    )
    state, _ = classify_role_boundary(
        test_statuses=[200, 200], body_accessed=True, ownership=ownership,
        expectation="UNPRIVILEGED", actor_session="a",
    )
    assert state == FindingState.CONFIRMED


def test_role_boundary_privileged_actor_is_expected_access():
    ownership = OwnershipEvidenceModel(
        owner_field="owner_id", owner_value="carol", matches_session="admin", confidence="high"
    )
    state, _ = classify_role_boundary(
        test_statuses=[200], body_accessed=True, ownership=ownership,
        expectation="PRIVILEGED", actor_session="admin",
    )
    assert state == FindingState.FALSE_POSITIVE


def test_role_boundary_own_data_is_not_a_contradiction():
    ownership = OwnershipEvidenceModel(
        owner_field="user_id", owner_value="alice", matches_session="a", confidence="high"
    )
    state, _ = classify_role_boundary(
        test_statuses=[200], body_accessed=True, ownership=ownership,
        expectation="UNPRIVILEGED", actor_session="a",
    )
    assert state == FindingState.FALSE_POSITIVE


def test_role_boundary_unknown_expectation_is_unproven():
    ownership = OwnershipEvidenceModel(
        owner_field="owner_id", owner_value="carol", matches_session="admin", confidence="high"
    )
    state, _ = classify_role_boundary(
        test_statuses=[200], body_accessed=True, ownership=ownership,
        expectation="UNKNOWN", actor_session="a",
    )
    assert state == FindingState.UNPROVEN


# --- Negative tests: scenarios that must NOT be flagged -----------------


def test_bfla_privileged_role_is_legitimately_allowed():
    """A role inside the boundary invoking the function with the baseline
    response is the authorization model working, not a finding."""
    state, _ = classify_bfla(
        baseline_status=200, test_statuses=[200, 200], body_accessed=True,
        body_matches_baseline=True, structure_matches_baseline=True, expectation="PRIVILEGED",
    )
    assert state == FindingState.FALSE_POSITIVE


def test_verify_bfla_status_only_access_without_representation_is_not_flagged():
    """A 200 whose body shares neither structure, values, nor sensitive
    fields with the baseline (e.g. a generic OK envelope) is not evidence
    the function executed for the actor. Status codes alone never flag."""
    state, _ = verify_bfla(200, [200, 200], _diff(), "UNPRIVILEGED")
    assert state == FindingState.FALSE_POSITIVE


def test_verify_role_boundary_without_owner_evidence_is_not_flagged():
    """Access with no identity/owner evidence in the response at all
    cannot contradict the role matrix."""
    ownership = OwnershipEvidenceModel(confidence="none")
    state, _ = verify_role_boundary([200, 200], ownership, True, "UNPRIVILEGED", "a")
    assert state == FindingState.FALSE_POSITIVE


def test_verify_role_boundary_denied_actor_is_not_flagged():
    """Ownership evidence in a baseline response is irrelevant when the
    actor itself was denied on every replay."""
    ownership = OwnershipEvidenceModel(
        owner_field="owner_id", owner_value="carol", matches_session="admin", confidence="high"
    )
    state, _ = verify_role_boundary([403, 403], ownership, False, "UNPRIVILEGED", "a")
    assert state == FindingState.FALSE_POSITIVE
