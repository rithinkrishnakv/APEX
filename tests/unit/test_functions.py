from apex.discovery.functions import declared_scopes, discover_functions, privilege_signals
from apex.models.core import Endpoint, Parameter, ParamLocation


def _endpoint(path: str, method: str = "GET", **kwargs) -> Endpoint:
    return Endpoint(path=path, method=method, **kwargs)


def test_discovers_admin_path_segment():
    candidates = discover_functions([_endpoint("/api/admin/users")])
    assert len(candidates) == 1
    assert any("admin" in signal for signal in candidates[0].signals)
    assert candidates[0].requires_resource is False


def test_discovers_admin_tag_and_scopes():
    endpoint = _endpoint(
        "/api/reports",
        tags=["Admin"],
        security=[{"oauth": ["admin:reports"]}],
    )
    candidates = discover_functions([endpoint])
    assert len(candidates) == 1
    assert candidates[0].scopes == ["admin:reports"]


def test_discovers_operation_text_mention():
    endpoint = _endpoint("/api/data", summary="Export all records")
    assert privilege_signals(endpoint)


def test_plain_resource_route_is_not_a_function():
    endpoint = _endpoint("/api/orders/{order_id}")
    assert discover_functions([endpoint]) == []


def test_non_get_functions_are_not_discovered():
    """APEX replays read-only requests only, so a state-changing function
    is never a test candidate even when the spec marks it privileged."""
    assert discover_functions([_endpoint("/api/admin/users", method="POST")]) == []


def test_parameterized_function_requires_resource():
    endpoint = _endpoint(
        "/api/admin/users/{user_id}",
        parameters=[Parameter(name="user_id", location=ParamLocation.PATH)],
    )
    candidates = discover_functions([endpoint])
    assert len(candidates) == 1
    assert candidates[0].requires_resource is True


def test_declared_scopes_flattens_requirements():
    endpoint = _endpoint("/api/x", security=[{"a": ["read"]}, {"b": ["admin", "read"]}])
    assert declared_scopes(endpoint) == ["admin", "read"]
