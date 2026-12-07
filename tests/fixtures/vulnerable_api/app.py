"""Intentionally vulnerable local API used only by APEX's test suite."""

from __future__ import annotations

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


def _user() -> str | None:
    token = request.headers.get("Authorization", "").removeprefix("Bearer ")
    return TOKENS.get(token)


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

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5005, debug=False)
