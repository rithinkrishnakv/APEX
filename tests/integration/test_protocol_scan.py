"""V7 integration: GraphQL replay and gRPC inventory over a fixture scan."""

import json
from pathlib import Path

import pytest
from app import GRAPHQL_MUTATION_CALLS, ORDERS

from apex.config.settings import ScanConfig
from apex.engine import ApexEngine
from apex.models.findings import FindingState, FindingType
from apex.storage.database import ScanDatabase

EXAMPLES = Path(__file__).resolve().parents[2] / "examples"
EMPTY_SPEC = {"openapi": "3.0.3", "paths": {}}


@pytest.fixture(autouse=True)
def _reset_graphql_fixture():
    GRAPHQL_MUTATION_CALLS.clear()
    ORDERS["1"] = {
        "id": "1", "user_id": "alice", "tenant_id": "red",
        "email": "alice@example.test", "order_total": 42,
    }
    ORDERS["2"] = {
        "id": "2", "user_id": "bob", "tenant_id": "blue",
        "email": "bob@example.test", "order_total": 13,
    }
    yield
    assert GRAPHQL_MUTATION_CALLS == [], "APEX sent a GraphQL mutation"
    assert set(ORDERS) == {"1", "2"}, "a GraphQL mutation changed fixture state"


def _config(tmp_path, **kwargs):
    kwargs.setdefault("output_dir", str(tmp_path / "evidence"))
    kwargs.setdefault("database_path", str(tmp_path / "apex.db"))
    kwargs.setdefault("rate_limit", 1000)
    kwargs.setdefault("max_requests", 1000)
    return ScanConfig(**kwargs)


def test_graphql_scan_confirms_vulnerable_field_and_holds_enforced(tmp_path, role_sessions):
    result = ApexEngine(_config(tmp_path, graphql_path="/graphql")).scan(
        EMPTY_SPEC, role_sessions
    )
    # order: owner a's order 1 read by b and admin, owner b's order 2
    # read by a and admin. secureOrder denies every non-owner with
    # HTTP 200 + data:null + errors, and produces nothing.
    assert len(result.findings) == 4
    assert all(f.type == FindingType.BOLA for f in result.findings)
    assert all(f.state == FindingState.CONFIRMED for f in result.findings)
    assert all(f.endpoint == "/graphql#order" for f in result.findings)
    assert all(f.protocol.protocol == "graphql" for f in result.findings)
    assert all(f.protocol.operation == "order" for f in result.findings)
    assert {(f.owner_session, f.test_session, f.resource_value) for f in result.findings} == {
        ("a", "b", "1"), ("a", "admin", "1"), ("b", "a", "2"), ("b", "admin", "2"),
    }
    # 2 testable fields x (owner a: 2 actors + owner b: 2 actors).
    assert result.protocol_candidates == 8
    report = result.protocol_report
    assert report is not None
    inventory = report.inventories[0]
    assert inventory.protocol == "graphql"
    assert inventory.source == "live introspection"
    kinds = {op.name: op.kind for op in inventory.operations}
    assert kinds == {
        "order": "query", "secureOrder": "query", "adminUsers": "query",
        "deleteOrder": "mutation", "orderUpdated": "subscription",
    }
    # GraphQL BOLA findings judge under the same V5/V6 layers as REST.
    assert result.invariant_report is not None
    violated = {e.rule.name for e in result.invariant_report.violated}
    assert "owner-only-read" in violated
    # Evidence carries the query document and a replayable curl body.
    finding = result.findings[0]
    evidence = Path(finding.evidence_dir)
    metadata = json.loads((evidence / "metadata.json").read_text(encoding="utf-8"))
    assert metadata["protocol"]["operation"] == "order"
    reproduction = (evidence / "reproduction.md").read_text(encoding="utf-8")
    assert "--data" in reproduction
    assert "ApexOrder" in reproduction
    assert "token-" not in reproduction
    # The inventory persists with the scan.
    db = ScanDatabase(tmp_path / "apex.db")
    try:
        stored = db.list_protocol_reports(1)
    finally:
        db.close()
    assert len(stored) == 1
    assert stored[0].protocol == "graphql"
    assert len(stored[0].operations) == 5


def test_graphql_introspection_file_replaces_live_introspection(tmp_path, role_sessions):
    result = ApexEngine(
        _config(
            tmp_path,
            graphql_introspection_file=str(EXAMPLES / "graphql-introspection.json"),
        )
    ).scan(EMPTY_SPEC, role_sessions)
    assert len(result.findings) == 4
    assert result.protocol_report is not None
    assert "introspection file" in result.protocol_report.inventories[0].source


def test_graphql_disabled_introspection_is_reported_not_safe(tmp_path, role_sessions):
    # /api/orders/1 is not a GraphQL endpoint: introspection yields no
    # schema, the surface is reported unexamined, and no finding (or
    # claim of safety) is produced from it.
    result = ApexEngine(_config(tmp_path, graphql_path="/api/orders/1")).scan(
        EMPTY_SPEC, role_sessions
    )
    assert result.findings == []
    assert any("not examined" in warning for warning in result.warnings)
    assert result.protocol_report is not None
    inventory = result.protocol_report.inventories[0]
    assert inventory.operations == []
    assert any("not examined" in note for note in inventory.notes)


def test_graphql_path_must_be_a_path_not_a_url(tmp_path, role_sessions):
    with pytest.raises(ValueError, match="graphql_path must be a path"):
        ApexEngine(
            _config(tmp_path, graphql_path="https://elsewhere.example/graphql")
        ).scan(EMPTY_SPEC, role_sessions)


def test_grpc_descriptor_is_inventoried_never_invoked(tmp_path, role_sessions):
    result = ApexEngine(
        _config(tmp_path, grpc_descriptor_file=str(EXAMPLES / "grpc-descriptor.json"))
    ).scan(EMPTY_SPEC, role_sessions)
    assert result.findings == []
    assert result.protocol_candidates == 0
    assert result.requests_made == 0
    report = result.protocol_report
    assert report is not None
    inventory = report.inventories[0]
    assert inventory.protocol == "grpc"
    assert inventory.services == ["apex.example.orders.v1.OrderService"]
    ops = {op.name: op for op in inventory.operations}
    assert ops["apex.example.orders.v1.OrderService/GetOrder"].resource_argument == "order_id"
    assert ops["apex.example.orders.v1.OrderService/WatchOrders"].kind == "server_streaming"
    assert inventory.testable_operations == []


def test_no_protocol_options_no_protocol_report(tmp_path, role_sessions):
    result = ApexEngine(_config(tmp_path)).scan(EMPTY_SPEC, role_sessions)
    assert result.protocol_report is None
    assert result.protocol_candidates == 0
    assert result.findings == []
