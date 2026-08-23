from apex.engine import _request_for
from apex.models.core import Endpoint, Parameter, ParamLocation, ResourceRef, SessionSpec


def _endpoint() -> Endpoint:
    return Endpoint(
        path="/orders/{order_id}",
        method="GET",
        parameters=[Parameter(name="order_id", location=ParamLocation.PATH)],
    )


def _resource() -> ResourceRef:
    return ResourceRef(kind="order", value="1837", owner_session="a")


def test_request_for_sends_session_cookies():
    """Session cookies are a documented session field (README session format)
    but were previously never sent — _request_for only forwarded
    session.headers, so any cookie-authenticated target would silently fail
    both requests and never produce a finding."""
    session = SessionSpec(
        name="a",
        base_url="https://example.test",
        headers={"X-Trace": "1"},
        cookies={"session_id": "abc123", "csrf": "tok"},
    )
    request = _request_for(session, _endpoint(), _resource())
    assert request.headers["X-Trace"] == "1"
    assert request.headers["Cookie"] == "session_id=abc123; csrf=tok"


def test_request_for_without_cookies_has_no_cookie_header():
    session = SessionSpec(name="a", base_url="https://example.test", headers={"Authorization": "Bearer t"})
    request = _request_for(session, _endpoint(), _resource())
    assert "Cookie" not in request.headers
