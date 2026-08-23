from apex.diff.normalize import canonical, normalize


def test_dynamic_values_are_normalized_with_sorted_keys():
    left = {"b": 1, "request_id": "x", "nested": {"timestamp": "now"}}
    right = {"nested": {"timestamp": "later"}, "request_id": "y", "b": 1}
    assert canonical(left, {"request_id", "timestamp"}) == canonical(right, {"request_id", "timestamp"})
    assert normalize(left, {"request_id"})["request_id"] == "<DYNAMIC>"
