from apex.findings.classifier import classify_bfla, classify_role_boundary
from apex.models.findings import FindingState, OwnershipEvidenceModel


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
