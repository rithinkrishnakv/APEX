"""V7 unit tests: GraphQL inventory/classification and gRPC discovery."""

import json

import pytest

from apex.config.settings import ScanConfig
from apex.findings.classifier import classify_graphql_access
from apex.models.findings import FindingState, OwnershipEvidenceModel
from apex.protocols.graphql import (
    build_query,
    extract_schema,
    field_accessed,
    load_introspection_file,
    parse_introspection,
    resource_kinds_for,
    variable_value,
)
from apex.protocols.grpc import load_descriptor_file, parse_descriptor
from apex.safety.governor import is_graphql_operation_allowed


def _ref(name, kind="OBJECT"):
    return {"kind": kind, "name": name, "ofType": None}


def _non_null(inner):
    return {"kind": "NON_NULL", "name": None, "ofType": inner}


def _field(name, type_ref, args=None, description=None):
    return {
        "name": name, "description": description, "args": args or [],
        "type": type_ref, "isDeprecated": False, "deprecationReason": None,
    }


def _arg(name, type_ref, default=None):
    return {"name": name, "description": None, "type": type_ref, "defaultValue": default}


def _type(name, kind="OBJECT", fields=None):
    return {
        "name": name, "kind": kind, "description": None, "fields": fields,
        "inputFields": None, "enumValues": None, "possibleTypes": None,
    }


def _schema_payload():
    order = _type("Order", fields=[
        _field("id", _ref("ID", "SCALAR")),
        _field("user_id", _ref("String", "SCALAR")),
        _field("email", _ref("String", "SCALAR")),
        _field("owner", _ref("User")),
        _field("secret", _ref("String", "SCALAR"),
               [_arg("key", _non_null(_ref("String", "SCALAR")))]),
    ])
    user = _type("User", fields=[
        _field("user_id", _ref("String", "SCALAR")),
        _field("role", _ref("String", "SCALAR")),
    ])
    query = _type("Query", fields=[
        _field("order", _ref("Order"), [_arg("id", _non_null(_ref("ID", "SCALAR")))]),
        _field("secureOrder", _ref("Order"),
               [_arg("orderId", _non_null(_ref("ID", "SCALAR")))]),
        _field("adminUsers", {"kind": "LIST", "name": None, "ofType": _ref("User")},
               description="Admin user listing"),
        _field("search", _ref("Order"), [
            _arg("id", _non_null(_ref("ID", "SCALAR"))),
            _arg("tenant", _non_null(_ref("String", "SCALAR"))),
        ]),
        _field("viewer", _ref("User")),
        _field("count", _ref("Int", "SCALAR"),
               [_arg("id", _non_null(_ref("Int", "SCALAR")))]),
    ])
    mutation = _type("Mutation", fields=[
        _field("deleteOrder", _ref("Boolean", "SCALAR"),
               [_arg("id", _non_null(_ref("ID", "SCALAR")))]),
    ])
    subscription = _type("Subscription", fields=[
        _field("orderUpdated", _ref("Order"), [_arg("id", _non_null(_ref("ID", "SCALAR")))]),
    ])
    return {"data": {"__schema": {
        "queryType": {"name": "Query"},
        "mutationType": {"name": "Mutation"},
        "subscriptionType": {"name": "Subscription"},
        "types": [query, mutation, subscription, order, user,
                  _type("ID", "SCALAR"), _type("String", "SCALAR"),
                  _type("Int", "SCALAR"), _type("Boolean", "SCALAR")],
    }}}


def _operations(payload=None):
    surface = parse_introspection(payload or _schema_payload(), source="test")
    return surface, {op.name: op for op in surface.inventory.operations}


def test_introspection_inventories_every_root_operation():
    _, ops = _operations()
    assert set(ops) == {
        "order", "secureOrder", "adminUsers", "search", "viewer", "count",
        "deleteOrder", "orderUpdated",
    }
    assert ops["order"].kind == "query"
    assert ops["deleteOrder"].kind == "mutation"
    assert ops["orderUpdated"].kind == "subscription"


def test_only_object_access_queries_are_testable():
    surface, ops = _operations()
    assert {op.name for op in surface.inventory.testable_operations} == {
        "order", "secureOrder",
    }
    assert ops["order"].resource_argument == "id"
    assert "order" in ops["order"].resource_kinds
    assert "order" in ops["secureOrder"].resource_kinds
    # Every non-testable operation says why, in its own notes.
    assert any("mutation" in note for note in ops["deleteOrder"].notes)
    assert any("subscription" in note for note in ops["orderUpdated"].notes)
    assert any("exactly one required ID-like" in note for note in ops["search"].notes)
    assert any("exactly one required ID-like" in note for note in ops["viewer"].notes)
    assert any("not an object type" in note for note in ops["count"].notes)


def test_privileged_signals_come_from_schema_text():
    _, ops = _operations()
    assert any("admin" in signal for signal in ops["adminUsers"].signals)


def test_selection_skips_required_argument_fields_and_nests_owner():
    surface, ops = _operations()
    selection = surface.selection_for(ops["order"])
    assert "id" in selection
    assert "user_id" in selection
    assert not any(item.startswith("secret") for item in selection)
    assert any(item.startswith("owner {") and "user_id" in item for item in selection)


def test_build_query_uses_a_variable_never_interpolation():
    surface, ops = _operations()
    operation_name, query = build_query(ops["secureOrder"], surface.selection_for(ops["secureOrder"]))
    assert operation_name == "ApexSecureOrder"
    assert query.startswith("query ApexSecureOrder($orderId: ID!)")
    assert "secureOrder(orderId: $orderId)" in query


def test_resource_kinds_are_deterministic_name_evidence():
    assert "order" in resource_kinds_for("order", "id")
    assert "order" in resource_kinds_for("getOrderById", "id")
    assert "order" in resource_kinds_for("secureOrder", "orderId")
    assert "user" in resource_kinds_for("userProfile", "user_id")


def test_variable_value_coerces_declared_scalar_types():
    _, ops = _operations()
    assert variable_value(ops["order"], "42") == "42"  # ID stays a string
    count = ops["count"]
    count.resource_argument = "id"
    assert variable_value(count, "42") == 42


def test_field_accessed_judges_data_not_status():
    # The GraphQL denial shape: HTTP 200, field null, errors present.
    denied = {"data": {"order": None}, "errors": [{"message": "forbidden", "path": ["order"]}]}
    assert field_accessed(200, denied, "order") is False
    # Partial success: data delivered alongside errors is still access.
    partial = {"data": {"order": {"id": "1"}}, "errors": [{"message": "degraded"}]}
    assert field_accessed(200, partial, "order") is True
    assert field_accessed(500, partial, "order") is False
    assert field_accessed(200, None, "order") is False
    assert field_accessed(200, {"data": None}, "order") is False


def test_extract_schema_accepts_saved_shapes_and_rejects_errors():
    payload = _schema_payload()
    assert extract_schema(payload) is not None
    assert extract_schema(payload["data"]) is not None
    assert extract_schema({"errors": [{"message": "introspection disabled"}]}) is None
    with pytest.raises(ValueError, match="introspection disabled"):
        parse_introspection(
            {"errors": [{"message": "introspection disabled"}]}, source="test"
        )


def test_load_introspection_file_round_trip_and_errors(tmp_path):
    path = tmp_path / "introspection.json"
    path.write_text(json.dumps(_schema_payload()), encoding="utf-8")
    assert extract_schema(load_introspection_file(path)) is not None
    with pytest.raises(ValueError, match="cannot load"):
        load_introspection_file(tmp_path / "missing.json")
    bad = tmp_path / "bad.json"
    bad.write_text("[1, 2]", encoding="utf-8")
    with pytest.raises(ValueError, match="JSON object"):
        load_introspection_file(bad)


def _ownership(confidence="high", matches="a"):
    return OwnershipEvidenceModel(
        owner_field="user_id", owner_value="alice",
        matches_session=matches, confidence=confidence,
    )


def test_classify_graphql_access_confirms_on_reproducible_owned_access():
    state, reason = classify_graphql_access(
        owner_accessed=True, actor_accessed=[True, True, True],
        ownership=_ownership(), body_accessed=True,
    )
    assert state == FindingState.CONFIRMED
    assert "ownership is established" in reason


def test_classify_graphql_access_denied_actor_is_not_a_finding():
    state, _ = classify_graphql_access(
        owner_accessed=True, actor_accessed=[False, False],
        ownership=_ownership(), body_accessed=False,
    )
    assert state == FindingState.FALSE_POSITIVE


def test_classify_graphql_access_without_ownership_is_unproven():
    state, _ = classify_graphql_access(
        owner_accessed=True, actor_accessed=[True],
        ownership=_ownership(confidence="low", matches=None), body_accessed=True,
    )
    assert state == FindingState.UNPROVEN


def test_classify_graphql_access_partial_replay_is_likely():
    state, _ = classify_graphql_access(
        owner_accessed=True, actor_accessed=[True, False],
        ownership=_ownership(), body_accessed=True,
    )
    assert state == FindingState.LIKELY


def test_safety_gate_allows_only_queries_when_opted_in():
    opted_in = ScanConfig(graphql_path="/graphql")
    assert is_graphql_operation_allowed("query", opted_in) is True
    assert is_graphql_operation_allowed("mutation", opted_in) is False
    assert is_graphql_operation_allowed("subscription", opted_in) is False
    assert is_graphql_operation_allowed("query", ScanConfig()) is False


def _descriptor_payload():
    return {"file": [{
        "name": "orders.proto",
        "package": "example.orders.v1",
        "messageType": [
            {"name": "GetOrderRequest", "field": [
                {"name": "order_id", "type": "TYPE_STRING"},
            ]},
            {"name": "Order", "field": [{"name": "id", "type": "TYPE_STRING"}]},
            {"name": "WatchRequest", "field": []},
        ],
        "service": [{
            "name": "OrderService",
            "method": [
                {"name": "GetOrder",
                 "inputType": ".example.orders.v1.GetOrderRequest",
                 "outputType": ".example.orders.v1.Order"},
                {"name": "WatchOrders",
                 "inputType": ".example.orders.v1.WatchRequest",
                 "outputType": ".example.orders.v1.Order",
                 "serverStreaming": True},
                {"name": "AdminExport",
                 "inputType": ".example.orders.v1.WatchRequest",
                 "outputType": ".example.orders.v1.Order",
                 "options": {"deprecated": True}},
            ],
        }],
    }]}


def test_grpc_descriptor_inventories_methods_without_invoking():
    inventory = parse_descriptor(_descriptor_payload(), source="test")
    assert inventory.protocol == "grpc"
    assert inventory.services == ["example.orders.v1.OrderService"]
    ops = {op.name: op for op in inventory.operations}
    get_order = ops["example.orders.v1.OrderService/GetOrder"]
    assert get_order.kind == "unary"
    assert get_order.resource_argument == "order_id"
    assert [arg.name for arg in get_order.arguments] == ["order_id"]
    assert ops["example.orders.v1.OrderService/WatchOrders"].kind == "server_streaming"
    admin = ops["example.orders.v1.OrderService/AdminExport"]
    assert any("admin" in signal for signal in admin.signals)
    assert any("deprecated" in note for note in admin.notes)
    # Discovery only: nothing is testable, and every operation says why.
    assert inventory.testable_operations == []
    assert all(
        any("no gRPC transport" in note for note in op.notes)
        for op in inventory.operations
    )


def test_grpc_single_file_descriptor_and_service_list_shapes():
    single = _descriptor_payload()["file"][0]
    inventory = parse_descriptor(single, source="test")
    assert len(inventory.operations) == 3

    listed = parse_descriptor(
        {"service": [{"name": "example.orders.v1.OrderService"}]}, source="test"
    )
    assert listed.services == ["example.orders.v1.OrderService"]
    assert listed.operations == []
    assert any("service list only" in note for note in listed.notes)


def test_grpc_descriptor_rejects_unknown_shapes_and_bad_files(tmp_path):
    with pytest.raises(ValueError, match="neither"):
        parse_descriptor({"nope": True}, source="test")
    with pytest.raises(ValueError, match="cannot load"):
        load_descriptor_file(tmp_path / "missing.json")
    path = tmp_path / "descriptor.json"
    path.write_text(json.dumps(_descriptor_payload()), encoding="utf-8")
    assert parse_descriptor(load_descriptor_file(path), source="test").operations
