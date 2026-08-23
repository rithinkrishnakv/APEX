from apex.discovery.resources import extract_resources, looks_like_identifier_name
from apex.models.core import Identity


def test_resource_extraction_is_name_and_value_conservative():
    resources = extract_resources({"order_id": 12, "name": "123", "nested": {"uuid": "123e4567-e89b-12d3-a456-426614174000"}}, "a", Identity(), "response")
    assert {(item.kind, item.value) for item in resources} == {("order", "12"), ("uuid", "123e4567-e89b-12d3-a456-426614174000")}
    assert not looks_like_identifier_name("description")
    assert not looks_like_identifier_name("request_id")
    assert not looks_like_identifier_name("order_total")
