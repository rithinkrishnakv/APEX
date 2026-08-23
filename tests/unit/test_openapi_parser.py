from apex.openapi.parser import parse_openapi


def test_parser_reads_parameters_security_and_response_schema():
    spec = {"openapi": "3.0.3", "paths": {"/orders/{id}": {"parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}], "get": {"security": [{"bearer": []}], "responses": {"200": {"content": {"application/json": {"schema": {"type": "object"}}}}}}}}}
    endpoint = parse_openapi(spec)[0]
    assert len(parse_openapi(spec)) == 1
    assert endpoint.method == "GET" and endpoint.path_parameters()[0].name == "id"
    assert endpoint.security and endpoint.responses[0].content_type == "application/json"
