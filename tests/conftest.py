from __future__ import annotations

import sys
import threading
from pathlib import Path

import pytest
from werkzeug.serving import make_server

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent / "fixtures" / "vulnerable_api"))


@pytest.fixture()
def vulnerable_api():
    from app import create_app

    server = make_server("127.0.0.1", 0, create_app())
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        thread.join(timeout=2)


@pytest.fixture()
def sessions(vulnerable_api):
    from apex.models.core import Identity, SessionSpec

    return [
        SessionSpec(name="a", base_url=vulnerable_api, headers={"Authorization": "Bearer token-a"}, identity=Identity(user_id="alice", tenant_id="red"), known_resources={"order": ["1"], "tenant": ["red"]}),
        SessionSpec(name="b", base_url=vulnerable_api, headers={"Authorization": "Bearer token-b"}, identity=Identity(user_id="bob", tenant_id="blue"), known_resources={"order": ["2"]}),
    ]


@pytest.fixture()
def role_sessions(vulnerable_api):
    """Two member sessions and one admin session for V2 function tests."""
    from apex.models.core import Identity, SessionSpec

    return [
        SessionSpec(name="a", base_url=vulnerable_api, headers={"Authorization": "Bearer token-a"}, identity=Identity(user_id="alice", tenant_id="red", role="member"), known_resources={"order": ["1"], "tenant": ["red"]}),
        SessionSpec(name="b", base_url=vulnerable_api, headers={"Authorization": "Bearer token-b"}, identity=Identity(user_id="bob", tenant_id="blue", role="member"), known_resources={"order": ["2"]}),
        SessionSpec(name="admin", base_url=vulnerable_api, headers={"Authorization": "Bearer token-admin"}, identity=Identity(user_id="carol", tenant_id="red", role="admin")),
    ]
