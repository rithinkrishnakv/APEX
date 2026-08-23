import httpx
import pytest

from apex.config.settings import ScanConfig
from apex.http.client import HostNotAllowed, HttpClient


def _client_with_mock_transport(config: ScanConfig, handler) -> HttpClient:
    client = HttpClient(config)
    client._client = httpx.Client(transport=httpx.MockTransport(handler))
    return client


def test_oversized_json_response_is_not_parsed_past_the_size_cap():
    """A response larger than max_response_bytes must not have its JSON body
    parsed from httpx's full, untruncated buffer — otherwise the documented
    response-size cap gives no real protection for JSON targets, which is
    the common case for an OpenAPI-driven tool."""
    payload = ('{"padding": "' + ("x" * 5000) + '"}').encode()

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=payload, headers={"content-type": "application/json"})

    config = ScanConfig(max_response_bytes=100, allowed_hosts=["example.test"])
    client = _client_with_mock_transport(config, handler)
    try:
        response = client.request("GET", "https://example.test/big")
        assert response.truncated is True
        assert response.json_body is None
    finally:
        client.close()


def test_response_within_cap_still_parses_json_normally():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b'{"ok": true}', headers={"content-type": "application/json"})

    config = ScanConfig(max_response_bytes=100, allowed_hosts=["example.test"])
    client = _client_with_mock_transport(config, handler)
    try:
        response = client.request("GET", "https://example.test/small")
        assert response.truncated is False
        assert response.json_body == {"ok": True}
    finally:
        client.close()


def test_empty_allowlist_denies_every_host():
    """The host allowlist must fail closed: an empty allowed_hosts means
    nothing is permitted, not that the check is skipped."""
    config = ScanConfig(allowed_hosts=[])
    client = HttpClient(config)
    try:
        with pytest.raises(HostNotAllowed):
            client.request("GET", "https://example.test/anything")
    finally:
        client.close()


def test_populated_allowlist_still_blocks_other_hosts():
    config = ScanConfig(allowed_hosts=["good.example.test"])
    client = HttpClient(config)
    try:
        with pytest.raises(HostNotAllowed):
            client.request("GET", "https://evil.example.test/anything")
    finally:
        client.close()
