"""Intentionally vulnerable local API used only by APEX's test suite."""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

from flask import Flask, jsonify, request

ORDERS = {
    "1": {"id": "1", "user_id": "alice", "tenant_id": "red", "email": "alice@example.test", "order_total": 42},
    "2": {"id": "2", "user_id": "bob", "tenant_id": "blue", "email": "bob@example.test", "order_total": 13},
}


def _user() -> str | None:
    token = request.headers.get("Authorization", "").replace("Bearer ", "", 1)
    return {"token-a": "alice", "token-b": "bob"}.get(token)


def _response(order_id: str):
    order = ORDERS.get(order_id)
    if not order:
        return jsonify({"error": "not found", "request_id": str(uuid4())}), 404
    return jsonify({**order, "served_at": datetime.now(timezone.utc).isoformat(), "request_id": str(uuid4())})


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

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5005, debug=False)
