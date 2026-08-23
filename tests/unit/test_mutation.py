from apex.mutation.engine import fill_path, mutate_json_value, mutate_mapping_value


def test_mutations_preserve_unrelated_values_and_record_change():
    path, records = fill_path("/orders/{id}", {"id": "a/b"})
    mapped, changes = mutate_mapping_value({"page": 1, "id": "1"}, "id", "2", "query")
    body, body_changes = mutate_json_value({"object": {"id": "1", "safe": True}}, ["object", "id"], "2")
    assert path == "/orders/a%2Fb" and records[0].after == "a/b"
    assert mapped == {"page": 1, "id": "2"} and changes[0].before == "1"
    assert body["object"]["safe"] and body_changes[0].field == "object.id"
