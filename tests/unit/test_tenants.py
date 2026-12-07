from apex.diff.compare import DiffResult
from apex.findings.classifier import classify_tenant_isolation
from apex.models.core import Identity, SessionSpec
from apex.models.findings import FindingState, TenantEvidenceModel
from apex.properties.tenants import analyze_tenant_evidence, find_tenant_values, tenant_of
from apex.verification.tenant import verify_tenant_isolation

TENANT_FIELDS = ["tenant_id", "tenantId", "organization_id"]


def _sessions() -> list[SessionSpec]:
    return [
        SessionSpec(name="a", base_url="http://127.0.0.1:5005", identity=Identity(user_id="alice", tenant_id="red")),
        SessionSpec(name="b", base_url="http://127.0.0.1:5005", identity=Identity(user_id="bob", tenant_id="blue")),
        SessionSpec(name="admin", base_url="http://127.0.0.1:5005", identity=Identity(user_id="carol", tenant_id="red", role="admin")),
    ]


def _evidence(**kwargs) -> TenantEvidenceModel:
    base = {"tenant_field": "tenant_id", "observed_values": ["red"], "foreign_values": ["red"],
            "matches_sessions": ["a"], "confidence": "high"}
    base.update(kwargs)
    return TenantEvidenceModel(**base)


def _diff(structure: bool = False, body: bool = False, sensitive: list[str] | None = None) -> DiffResult:
    return DiffResult(
        status_equal=True, body_equal=body, structure_equal=structure,
        shared_sensitive=sensitive or [], notes=[],
    )


def test_tenant_of_returns_declared_tenant_and_none_when_absent():
    sessions = _sessions()
    assert tenant_of(sessions[0]) == "red"
    assert tenant_of(SessionSpec(name="x", base_url="http://127.0.0.1:5005", identity=Identity())) is None
    assert tenant_of(SessionSpec(name="y", base_url="http://127.0.0.1:5005", identity=Identity(tenant_id="  "))) is None


def test_find_tenant_values_collects_nested_and_list_values():
    body = {
        "tenant_id": "red",
        "users": [
            {"user_id": "alice", "tenant_id": "red"},
            {"user_id": "bob", "tenant_id": "blue"},
        ],
    }
    field, values = find_tenant_values(body, TENANT_FIELDS)
    assert field == "tenant_id"
    assert values == ["red", "blue"]


def test_analyze_tenant_evidence_foreign_value_matching_another_session_is_high():
    evidence = analyze_tenant_evidence({"tenant_id": "red"}, TENANT_FIELDS, _sessions(), "b")
    assert evidence.confidence == "high"
    assert evidence.foreign_values == ["red"]
    # Both configured sessions in tenant red match the observed value.
    assert evidence.matches_sessions == ["a", "admin"]


def test_analyze_tenant_evidence_only_own_tenant_is_not_a_leak():
    evidence = analyze_tenant_evidence({"tenant_id": "blue"}, TENANT_FIELDS, _sessions(), "b")
    assert evidence.foreign_values == []
    assert evidence.confidence == "none"


def test_analyze_tenant_evidence_unmatched_foreign_value_stays_low():
    evidence = analyze_tenant_evidence({"tenant_id": "green"}, TENANT_FIELDS, _sessions(), "b")
    assert evidence.foreign_values == ["green"]
    assert evidence.confidence == "low"


def test_analyze_tenant_evidence_mixed_tenant_list_names_both():
    body = {"users": [
        {"user_id": "alice", "tenant_id": "red"},
        {"user_id": "bob", "tenant_id": "blue"},
    ]}
    evidence = analyze_tenant_evidence(body, TENANT_FIELDS, _sessions(), "a")
    assert evidence.observed_values == ["red", "blue"]
    assert evidence.foreign_values == ["blue"]
    assert evidence.confidence == "high"


def test_analyze_tenant_evidence_without_tenant_field_is_none():
    evidence = analyze_tenant_evidence({"id": "1", "total": 42}, TENANT_FIELDS, _sessions(), "b")
    assert evidence.confidence == "none"
    assert evidence.tenant_field is None


def test_tenant_confirmed_needs_reproducibility_and_foreign_tenant_evidence():
    state, _ = classify_tenant_isolation(
        owner_status=200, test_statuses=[200, 200, 200], body_accessed=True,
        body_matches_owner=True, tenant_evidence=_evidence(),
        actor_tenant="blue", owner_tenant="red",
    )
    assert state == FindingState.CONFIRMED


def test_tenant_partial_reproducibility_is_likely():
    state, _ = classify_tenant_isolation(
        owner_status=200, test_statuses=[200, 403, 200], body_accessed=True,
        body_matches_owner=True, tenant_evidence=_evidence(),
        actor_tenant="blue", owner_tenant="red",
    )
    assert state == FindingState.LIKELY


def test_tenant_unmatched_foreign_value_is_unproven_not_confirmed():
    state, _ = classify_tenant_isolation(
        owner_status=200, test_statuses=[200, 200], body_accessed=True,
        body_matches_owner=True,
        tenant_evidence=_evidence(observed_values=["green"], foreign_values=["green"],
                                   matches_sessions=[], confidence="low"),
        actor_tenant="blue", owner_tenant="red",
    )
    assert state == FindingState.UNPROVEN


def test_tenant_body_match_without_tenant_fields_is_unproven():
    state, _ = classify_tenant_isolation(
        owner_status=200, test_statuses=[200, 200], body_accessed=True,
        body_matches_owner=True, tenant_evidence=TenantEvidenceModel(),
        actor_tenant="blue", owner_tenant="red",
    )
    assert state == FindingState.UNPROVEN


def test_tenant_same_tenant_sessions_are_not_a_finding():
    state, _ = classify_tenant_isolation(
        owner_status=200, test_statuses=[200], body_accessed=True,
        body_matches_owner=True, tenant_evidence=_evidence(),
        actor_tenant="red", owner_tenant="red",
    )
    assert state == FindingState.FALSE_POSITIVE


def test_tenant_missing_tenant_metadata_is_not_a_finding():
    state, _ = classify_tenant_isolation(
        owner_status=200, test_statuses=[200], body_accessed=True,
        body_matches_owner=True, tenant_evidence=_evidence(),
        actor_tenant=None, owner_tenant="red",
    )
    assert state == FindingState.FALSE_POSITIVE


def test_tenant_denied_actor_is_not_a_finding():
    state, _ = classify_tenant_isolation(
        owner_status=200, test_statuses=[403, 403], body_accessed=False,
        body_matches_owner=False, tenant_evidence=_evidence(),
        actor_tenant="blue", owner_tenant="red",
    )
    assert state == FindingState.FALSE_POSITIVE


def test_tenant_response_naming_only_the_actors_tenant_is_not_a_finding():
    state, _ = classify_tenant_isolation(
        owner_status=200, test_statuses=[200], body_accessed=True,
        body_matches_owner=False,
        tenant_evidence=_evidence(observed_values=["blue"], foreign_values=[],
                                   matches_sessions=["b"], confidence="none"),
        actor_tenant="blue", owner_tenant="red",
    )
    assert state == FindingState.FALSE_POSITIVE


def test_verify_tenant_isolation_confirms_on_foreign_fields_without_body_match():
    """The V3 distinction from BOLA: the leak lives in the tenant fields
    the actor received, so a per-tenant representation that differs from
    the owner's still confirms when it names the owner's tenant."""
    state, _ = verify_tenant_isolation(
        200, [200, 200], _evidence(), _diff(), "blue", "red",
    )
    assert state == FindingState.CONFIRMED


def test_verify_tenant_isolation_status_only_access_without_representation_is_not_flagged():
    """A 200 with an empty body and no tenant fields is not evidence of a
    cross-tenant leak. Status codes alone never flag."""
    state, _ = verify_tenant_isolation(
        200, [200, 200], TenantEvidenceModel(), _diff(), "blue", "red",
    )
    assert state == FindingState.FALSE_POSITIVE


def test_verify_tenant_isolation_denied_actor_is_not_flagged():
    """Tenant evidence in a response the actor never successfully
    received cannot confirm a leak."""
    state, _ = verify_tenant_isolation(
        200, [403, 403], _evidence(), _diff(), "blue", "red",
    )
    assert state == FindingState.FALSE_POSITIVE
