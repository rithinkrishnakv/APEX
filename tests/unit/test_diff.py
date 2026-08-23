from apex.diff.compare import compare_responses
from apex.models.core import NormalizedResponse


def test_diff_compares_body_structure_and_sensitive_fields():
    a = NormalizedResponse(request_url="x", status=200, json_body={"email": "a", "request_id": "one"})
    b = NormalizedResponse(request_url="x", status=200, json_body={"email": "a", "request_id": "two"})
    diff = compare_responses(a, b, {"request_id"}, ["email"])
    assert diff.equivalent and diff.structure_equal and diff.shared_sensitive == ["email"]
