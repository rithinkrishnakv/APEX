from apex.models.core import Endpoint, FunctionCandidate, Identity, SessionSpec
from apex.properties.roles import RoleExpectation, build_role_matrix, find_role_values

PRIVILEGED = ["admin", "administrator"]


def _candidate(path: str = "/api/admin/users", security=None) -> FunctionCandidate:
    return FunctionCandidate(
        endpoint=Endpoint(path=path, method="GET", security=security or []),
        signals=["path segment 'admin' suggests a privileged function"],
    )


def _session(name: str, role: str | None) -> SessionSpec:
    return SessionSpec(
        name=name, base_url="https://example.test", identity=Identity(user_id=name, role=role)
    )


def test_privileged_role_is_expected_privileged():
    matrix = build_role_matrix([_session("carol", "admin")], [_candidate()], PRIVILEGED)
    cell = matrix.cell_for("carol", "GET", "/api/admin/users")
    assert cell is not None and cell.expectation == RoleExpectation.PRIVILEGED


def test_member_role_is_expected_unprivileged():
    matrix = build_role_matrix([_session("alice", "member")], [_candidate()], PRIVILEGED)
    cell = matrix.cell_for("alice", "GET", "/api/admin/users")
    assert cell is not None and cell.expectation == RoleExpectation.UNPRIVILEGED


def test_missing_role_metadata_is_unknown():
    """Without researcher-supplied role metadata the matrix must not guess:
    an expectation is an input to the experiment, never an inference."""
    matrix = build_role_matrix([_session("alice", None)], [_candidate()], PRIVILEGED)
    cell = matrix.cell_for("alice", "GET", "/api/admin/users")
    assert cell is not None and cell.expectation == RoleExpectation.UNKNOWN


def test_declared_scope_match_grants_privileged_expectation():
    candidate = _candidate(security=[{"oauth": ["role:auditor"]}])
    matrix = build_role_matrix([_session("amy", "auditor")], [candidate], PRIVILEGED)
    cell = matrix.cell_for("amy", "GET", "/api/admin/users")
    assert cell is not None and cell.expectation == RoleExpectation.PRIVILEGED
    assert any("scope" in basis for basis in cell.basis)


def test_role_matching_is_case_insensitive():
    matrix = build_role_matrix([_session("carol", "Admin")], [_candidate()], PRIVILEGED)
    cell = matrix.cell_for("carol", "GET", "/api/admin/users")
    assert cell is not None and cell.expectation == RoleExpectation.PRIVILEGED


def test_find_role_values_collects_nested_scalars_once():
    body = {"caller": {"role": "admin"}, "users": [{"role": "member"}, {"role": "admin"}]}
    assert find_role_values(body, ["role"]) == ["admin", "member"]


def test_find_role_values_ignores_structured_values():
    assert find_role_values({"role": {"name": "admin"}}, ["role"]) == []
