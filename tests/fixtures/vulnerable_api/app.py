"""Intentionally vulnerable local API used only by APEX's test suite."""

from __future__ import annotations

import base64
import json as _json
import time as _time
from datetime import datetime, timezone
from uuid import uuid4

from flask import Flask, jsonify, request

ORDERS = {
    "1": {"id": "1", "user_id": "alice", "tenant_id": "red", "email": "alice@example.test", "order_total": 42},
    "2": {"id": "2", "user_id": "bob", "tenant_id": "blue", "email": "bob@example.test", "order_total": 13},
}

USERS = {
    "alice": {"user_id": "alice", "role": "member", "tenant_id": "red", "email": "alice@example.test"},
    "bob": {"user_id": "bob", "role": "member", "tenant_id": "blue", "email": "bob@example.test"},
    "carol": {"user_id": "carol", "role": "admin", "tenant_id": "red", "email": "carol@example.test"},
}

TOKENS = {"token-a": "alice", "token-b": "bob", "token-admin": "carol"}

# Notes are the V4 workflow fixture: resources the scan itself creates,
# mutates across sessions, and cleans up. Each note is owned by the
# session that created it; the vulnerable routes never check ownership
# on transitions, the /secure routes always do.
NOTES: dict[str, dict] = {}
_NOTE_SEQ = [0]


def _next_note_id() -> str:
    _NOTE_SEQ[0] += 1
    return str(_NOTE_SEQ[0])


def _create_note(user_id: str, body: dict | None, *, mass_assign: bool = False) -> tuple[dict, int]:
    title = (body or {}).get("title", "untitled")
    note_id = _next_note_id()
    user = USERS[user_id]
    note = {
        "id": note_id, "user_id": user_id, "tenant_id": user["tenant_id"],
        "title": title, "status": "open", "role": "member", "is_admin": False,
    }
    if mass_assign and body:
        # V8 vulnerable: protected properties are copied from the client.
        for field in ("role", "is_admin"):
            if field in body:
                note[field] = body[field]
    NOTES[note_id] = note
    return note, 201


def _get_note(note_id: str) -> dict | None:
    return NOTES.get(note_id)


def _apply_note_patch(note: dict, body: dict | None, *, mass_assign: bool = False) -> dict:
    fields = ("title", "status", "role", "is_admin") if mass_assign else ("title", "status")
    for field in fields:
        if body and field in body:
            note[field] = body[field]
    return note


def _user() -> str | None:
    token = request.headers.get("Authorization", "").removeprefix("Bearer ")
    return TOKENS.get(token)


def _jwt_claims(token: str) -> dict | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        payload = parts[1] + "=" * (-len(parts[1]) % 4)
        claims = _json.loads(base64.urlsafe_b64decode(payload.encode()))
    except Exception:
        return None
    return claims if isinstance(claims, dict) else None


def _token_user(token: str | None, *, strict: bool = False) -> str | None:
    if not token:
        return None
    if token in TOKENS:
        return TOKENS[token]
    claims = _jwt_claims(token)
    if claims and claims.get("sub") in USERS:
        if strict:
            # Enforced: expiry and audience are checked.
            if int(claims.get("exp", 0)) < int(_time.time()):
                return None
            if claims.get("aud") != "apex-fixture":
                return None
        # Vulnerable default: exp/aud/signature are never checked.
        return str(claims["sub"])
    return None


def _current() -> dict | None:
    user_id = _user()
    return USERS.get(user_id) if user_id else None


def _dynamic() -> dict:
    return {"served_at": datetime.now(timezone.utc).isoformat(), "request_id": str(uuid4())}


def _response(order_id: str):
    order = ORDERS.get(order_id)
    if not order:
        return jsonify({"error": "not found", "request_id": str(uuid4())}), 404
    return jsonify({**order, **_dynamic()})

# --- V7 GraphQL fixture -------------------------------------------------
# A hand-rolled GraphQL endpoint (no extra dependency): introspection,
# one vulnerable object query, one ownership-enforced object query that
# denies with HTTP 200 + data:null + errors (the status-code trap), a
# privileged no-argument query, and a mutation APEX must inventory but
# never send. GRAPHQL_MUTATION_CALLS lets tests prove it never did.
GRAPHQL_MUTATION_CALLS: list[str] = []


def _gql_type(name: str, kind: str = "OBJECT", fields: list | None = None) -> dict:
    return {
        "name": name, "kind": kind, "description": None,
        "fields": fields, "inputFields": None, "enumValues": None,
        "possibleTypes": None,
    }


def _gql_ref(name: str, kind: str = "OBJECT") -> dict:
    return {"kind": kind, "name": name, "ofType": None}


def _gql_non_null(inner: dict) -> dict:
    return {"kind": "NON_NULL", "name": None, "ofType": inner}


def _gql_field(name: str, type_ref: dict, args: list | None = None,
               description: str | None = None) -> dict:
    return {
        "name": name, "description": description, "args": args or [],
        "type": type_ref, "isDeprecated": False, "deprecationReason": None,
    }


def _gql_id_arg(name: str = "id") -> dict:
    return {
        "name": name, "description": None,
        "type": _gql_non_null(_gql_ref("ID", "SCALAR")), "defaultValue": None,
    }


def _graphql_schema() -> dict:
    order_fields = [
        _gql_field("id", _gql_ref("ID", "SCALAR")),
        _gql_field("user_id", _gql_ref("String", "SCALAR")),
        _gql_field("tenant_id", _gql_ref("String", "SCALAR")),
        _gql_field("email", _gql_ref("String", "SCALAR")),
        _gql_field("order_total", _gql_ref("Int", "SCALAR")),
    ]
    return {
        "queryType": {"name": "Query"},
        "mutationType": {"name": "Mutation"},
        "subscriptionType": {"name": "Subscription"},
        "types": [
            _gql_type("Query", fields=[
                _gql_field("order", _gql_ref("Order"), [_gql_id_arg()]),
                _gql_field("secureOrder", _gql_ref("Order"), [_gql_id_arg()]),
                _gql_field(
                    "adminUsers",
                    {"kind": "LIST", "name": None, "ofType": _gql_ref("User")},
                    description="Admin user listing",
                ),
            ]),
            _gql_type("Mutation", fields=[
                _gql_field("deleteOrder", _gql_ref("Boolean", "SCALAR"), [_gql_id_arg()]),
            ]),
            _gql_type("Subscription", fields=[
                _gql_field("orderUpdated", _gql_ref("Order"), [_gql_id_arg()]),
            ]),
            _gql_type("Order", fields=order_fields),
            _gql_type("User", fields=[
                _gql_field("user_id", _gql_ref("String", "SCALAR")),
                _gql_field("role", _gql_ref("String", "SCALAR")),
                _gql_field("email", _gql_ref("String", "SCALAR")),
            ]),
            _gql_type("ID", "SCALAR"),
            _gql_type("String", "SCALAR"),
            _gql_type("Int", "SCALAR"),
            _gql_type("Boolean", "SCALAR"),
        ],
    }


def create_app() -> Flask:
    app = Flask(__name__)

    @app.get("/api/orders/<order_id>")
    def vulnerable_order(order_id: str):
        """Vulnerable: authentication but no object ownership enforcement."""
        if not _user():
            return jsonify({"error": "unauthorized"}), 401
        return _response(order_id)

    @app.get("/api/secure/orders/<order_id>")
    def secure_order(order_id: str):
        user = _user()
        if not user:
            return jsonify({"error": "unauthorized"}), 401
        order = ORDERS.get(order_id)
        if not order:
            return jsonify({"error": "not found"}), 404
        if order["user_id"] != user:
            return jsonify({"error": "forbidden", "request_id": str(uuid4())}), 403
        return _response(order_id)

    @app.get("/api/admin/users")
    def admin_users():
        """Vulnerable BFLA: any authenticated session can invoke the admin
        user-listing function; the caller's role is never checked."""
        if not _user():
            return jsonify({"error": "unauthorized"}), 401
        return jsonify({"users": list(USERS.values()), **_dynamic()})

    @app.get("/api/admin/reports")
    def admin_reports():
        """Enforced: only sessions with the admin role may invoke this function."""
        current = _current()
        if not current:
            return jsonify({"error": "unauthorized"}), 401
        if current["role"] != "admin":
            return jsonify({"error": "forbidden", "request_id": str(uuid4())}), 403
        return jsonify(
            {"report": "quarterly-summary", "generated_for": current["user_id"], "role": "admin", **_dynamic()}
        )

    @app.get("/api/admin/export")
    def admin_export():
        """Vulnerable role boundary: the export is owned by the admin
        account, but any authenticated session receives it. The privileged
        representation carries extra fields, so a caller's body never
        equals the baseline body — the leak is visible only through the
        ownership evidence naming the admin session."""
        current = _current()
        if not current:
            return jsonify({"error": "unauthorized"}), 401
        export = {"format": "csv", "rows": 3}
        if current["role"] == "admin":
            export["filters"] = {"tenant_id": "all"}
            return jsonify({"owner_id": "carol", "role": "admin", "export": export, **_dynamic()})
        return jsonify({"owner_id": "carol", "export": export, **_dynamic()})

    @app.get("/api/tenants/<tenant_id>/users")
    def tenant_users(tenant_id: str):
        """Vulnerable tenant isolation: any authenticated session can list
        another tenant's users; the response carries the other tenant's
        tenant_id values, including one user record per member."""
        if not _user():
            return jsonify({"error": "unauthorized"}), 401
        members = [u for u in USERS.values() if u["tenant_id"] == tenant_id]
        if not members:
            return jsonify({"error": "not found", "request_id": str(uuid4())}), 404
        return jsonify({"tenant_id": tenant_id, "users": members, **_dynamic()})

    @app.get("/api/secure/tenants/<tenant_id>/users")
    def secure_tenant_users(tenant_id: str):
        """Enforced: a session may only list users of its own tenant."""
        current = _current()
        if not current:
            return jsonify({"error": "unauthorized"}), 401
        if current["tenant_id"] != tenant_id:
            return jsonify({"error": "forbidden", "request_id": str(uuid4())}), 403
        members = [u for u in USERS.values() if u["tenant_id"] == tenant_id]
        return jsonify({"tenant_id": tenant_id, "users": members, **_dynamic()})

    @app.post("/api/notes")
    def create_note():
        """V4 create: the note is owned by the creating session."""
        user = _user()
        if not user:
            return jsonify({"error": "unauthorized"}), 401
        note, status = _create_note(user, request.get_json(silent=True), mass_assign=True)
        return jsonify({**note, **_dynamic()}), status

    @app.get("/api/notes/<note_id>")
    def get_note(note_id: str):
        """Owner-checked read: only the creating session may read a note."""
        user = _user()
        if not user:
            return jsonify({"error": "unauthorized"}), 401
        note = _get_note(note_id)
        if not note:
            return jsonify({"error": "not found", "request_id": str(uuid4())}), 404
        if note["user_id"] != user:
            return jsonify({"error": "forbidden", "request_id": str(uuid4())}), 403
        return jsonify({**note, **_dynamic()})

    @app.patch("/api/notes/<note_id>")
    def patch_note(note_id: str):
        """Vulnerable transition: any authenticated session may change a
        note's title/status, regardless of who created it."""
        if not _user():
            return jsonify({"error": "unauthorized"}), 401
        note = _get_note(note_id)
        if not note:
            return jsonify({"error": "not found", "request_id": str(uuid4())}), 404
        return jsonify({**_apply_note_patch(note, request.get_json(silent=True), mass_assign=True), **_dynamic()})

    @app.delete("/api/notes/<note_id>")
    def delete_note(note_id: str):
        """Vulnerable transition: any authenticated session may delete a note."""
        if not _user():
            return jsonify({"error": "unauthorized"}), 401
        note = NOTES.pop(note_id, None)
        if not note:
            return jsonify({"error": "not found", "request_id": str(uuid4())}), 404
        return jsonify({"deleted": note_id, **_dynamic()})

    @app.post("/api/secure/notes")
    def create_secure_note():
        user = _user()
        if not user:
            return jsonify({"error": "unauthorized"}), 401
        note, status = _create_note(user, request.get_json(silent=True))
        return jsonify({**note, **_dynamic()}), status

    @app.get("/api/secure/notes/<note_id>")
    def get_secure_note(note_id: str):
        user = _user()
        if not user:
            return jsonify({"error": "unauthorized"}), 401
        note = _get_note(note_id)
        if not note:
            return jsonify({"error": "not found", "request_id": str(uuid4())}), 404
        if note["user_id"] != user:
            return jsonify({"error": "forbidden", "request_id": str(uuid4())}), 403
        return jsonify({**note, **_dynamic()})

    @app.patch("/api/secure/notes/<note_id>")
    def patch_secure_note(note_id: str):
        """Enforced transition: only the creating session may change a note."""
        user = _user()
        if not user:
            return jsonify({"error": "unauthorized"}), 401
        note = _get_note(note_id)
        if not note:
            return jsonify({"error": "not found", "request_id": str(uuid4())}), 404
        if note["user_id"] != user:
            return jsonify({"error": "forbidden", "request_id": str(uuid4())}), 403
        return jsonify({**_apply_note_patch(note, request.get_json(silent=True)), **_dynamic()})

    @app.delete("/api/secure/notes/<note_id>")
    def delete_secure_note(note_id: str):
        """Enforced transition: only the creating session may delete a note."""
        user = _user()
        if not user:
            return jsonify({"error": "unauthorized"}), 401
        note = _get_note(note_id)
        if not note:
            return jsonify({"error": "not found", "request_id": str(uuid4())}), 404
        if note["user_id"] != user:
            return jsonify({"error": "forbidden", "request_id": str(uuid4())}), 403
        NOTES.pop(note_id, None)
        return jsonify({"deleted": note_id, **_dynamic()})

    @app.get("/api/profile")
    def profile():
        """V9 vulnerable: a session cookie silently overrides the
        Authorization header, and JWT exp/aud are never checked."""
        cookie_user = _token_user(request.cookies.get("session"))
        header_user = _token_user((request.headers.get("Authorization") or "").removeprefix("Bearer ").strip() or None)
        user = cookie_user or header_user
        if not user:
            return jsonify({"error": "unauthorized"}), 401
        return jsonify({**USERS[user], **_dynamic()})

    @app.get("/api/secure/profile")
    def secure_profile():
        """Enforced: header credential only, JWT exp/aud checked."""
        user = _token_user((request.headers.get("Authorization") or "").removeprefix("Bearer ").strip() or None, strict=True)
        if not user:
            return jsonify({"error": "unauthorized"}), 401
        return jsonify({**USERS[user], **_dynamic()})

    @app.post("/graphql")
    def graphql():
        """V7 GraphQL surface: vulnerable + enforced object queries.

        ``order`` checks authentication only; ``secureOrder`` enforces
        ownership and denies the GraphQL way — HTTP 200, the field
        null, an errors array — so a status-code-only check would
        report a leak where the boundary held. ``deleteOrder`` is a
        mutation: APEX must inventory it and never send it.
        """
        user = _user()
        if not user:
            return jsonify({"errors": [{"message": "unauthorized"}]}), 401
        body = request.get_json(silent=True) or {}
        query = str(body.get("query") or "")
        variables = body.get("variables") or {}
        if "__schema" in query:
            return jsonify({"data": {"__schema": _graphql_schema()}})
        if "deleteOrder" in query:
            GRAPHQL_MUTATION_CALLS.append(str(variables.get("id")))
            ORDERS.pop(str(variables.get("id")), None)
            return jsonify({"data": {"deleteOrder": True}})
        for field in ("secureOrder", "order"):
            if field in query:
                order = ORDERS.get(str(variables.get("id")))
                if order is None:
                    return jsonify({
                        "data": {field: None},
                        "errors": [{"message": "not found", "path": [field]}],
                    })
                if field == "secureOrder" and order["user_id"] != user:
                    return jsonify({
                        "data": {field: None},
                        "errors": [{"message": "forbidden", "path": [field]}],
                    })
                return jsonify({"data": {field: dict(order)}})
        return jsonify({
            "data": None,
            "errors": [{"message": "unknown operation"}],
        }), 400

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5005, debug=False)
