from apex.models.core import Identity, SessionSpec
from apex.properties.ownership import analyze_ownership


def test_ownership_matches_known_session_identity():
    session = SessionSpec(name="a", base_url="https://example.test", identity=Identity(user_id="alice"))
    evidence = analyze_ownership({"user_id": "alice"}, ["user_id"], [session])
    assert evidence.confidence == "high" and evidence.matches_session == "a"


def test_ownership_ignores_identity_of_sessions_not_passed_in():
    """The engine must only pass the resource's owner (session A) here. If it
    passed every session, a coincidental identity match on the tester
    (session B) would satisfy `matches_session` and could yield a false
    CONFIRMED finding whose evidence never actually tied the object to A."""
    owner = SessionSpec(name="a", base_url="https://example.test", identity=Identity(user_id="alice"))
    evidence = analyze_ownership({"user_id": "bob"}, ["user_id"], [owner])
    assert evidence.matches_session is None
    assert evidence.confidence == "low"
