import json

from apex.sessions.manager import SessionManager


def test_session_file_loads_and_cookie_header_is_created(tmp_path):
    path = tmp_path / "session.json"
    path.write_text(json.dumps({"name": "a", "base_url": "https://example.test", "cookies": {"sid": "secret"}}))
    manager = SessionManager()
    manager.load_file(path)
    assert manager.request_headers("a")["Cookie"] == "sid=secret"
