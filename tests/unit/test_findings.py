from apex.findings.classifier import classify_bola
from apex.models.findings import FindingState, OwnershipEvidenceModel


def test_bola_requires_ownership_for_confirmation():
    state, _ = classify_bola(original_status=200, test_statuses=[200, 200], ownership=OwnershipEvidenceModel(confidence="high", matches_session="a"), body_accessed=True)
    unknown, _ = classify_bola(original_status=200, test_statuses=[200], ownership=OwnershipEvidenceModel(), body_accessed=True)
    assert state == FindingState.CONFIRMED and unknown == FindingState.UNPROVEN
