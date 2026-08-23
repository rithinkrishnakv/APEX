from apex.util.redact import redact_headers, redact_json, redact_text


def test_credentials_are_redacted_from_all_rendering_paths():
    assert redact_headers({"Authorization": "Bearer abc"})["Authorization"] == "<REDACTED>"
    assert redact_json({"access_token": "abc"})["access_token"] == "<REDACTED>"
    assert "abc" not in redact_text("Authorization: Bearer abc")
