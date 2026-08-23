# src/apex/http/client.py
"""Safe HTTP execution with allowlist, rate limiting, and size caps."""

from __future__ import annotations

import time
from typing import Any
from urllib.parse import urlparse

import httpx

from apex.config.settings import ScanConfig
from apex.models.core import NormalizedResponse


class BudgetExceeded(RuntimeError):
    pass


class HostNotAllowed(RuntimeError):
    pass


class RateLimiter:
    def __init__(self, rate_limit: float, max_requests: int) -> None:
        self._min_interval = 1.0 / rate_limit if rate_limit > 0 else 0.0
        self._max_requests = max_requests
        self._count = 0
        self._last = 0.0

    def acquire(self) -> None:
        if self._count >= self._max_requests:
            raise BudgetExceeded(f"request budget of {self._max_requests} exhausted")
        now = time.monotonic()
        wait = self._min_interval - (now - self._last)
        if wait > 0:
            time.sleep(wait)
        self._last = time.monotonic()
        self._count += 1

    @property
    def count(self) -> int:
        return self._count


class HttpClient:
    def __init__(self, config: ScanConfig) -> None:
        self._config = config
        self._limiter = RateLimiter(config.rate_limit, config.max_requests)
        self._client = httpx.Client(
            timeout=config.timeout,
            verify=config.verify_tls,
            follow_redirects=config.follow_redirects,
        )

    def close(self) -> None:
        self._client.close()

    def _check_host(self, url: str) -> None:
        host = urlparse(url).hostname or ""
        allowed = self._config.allowed_hosts
        # Fail closed: an empty allowlist means nothing is allowed, not that the
        # check is skipped. `if allowed and ...` previously let every host through
        # whenever allowed_hosts was empty instead of denying by default.
        if host not in allowed:
            raise HostNotAllowed(f"host '{host}' is not in the allowlist")

    def request(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        params: dict[str, str] | None = None,
        json_body: Any | None = None,
    ) -> NormalizedResponse:
        self._check_host(url)
        self._limiter.acquire()
        try:
            resp = self._client.request(
                method, url, headers=headers or {}, params=params or None, json=json_body
            )
        except httpx.HTTPError as exc:
            return NormalizedResponse(
                request_url=url, status=0, headers={}, content_type=None,
                text="", json_body=None, error=str(exc),
            )

        raw = resp.content
        truncated = len(raw) > self._config.max_response_bytes
        if truncated:
            raw = raw[: self._config.max_response_bytes]
        text = resp.text if not truncated else raw.decode("utf-8", errors="replace")
        json_body = None
        content_type = resp.headers.get("content-type")
        # Only parse JSON from responses that respected the size cap. resp.json()
        # re-parses httpx's full buffered content regardless of `truncated`, which
        # previously let an oversized body bypass max_response_bytes entirely.
        if content_type and "json" in content_type and not truncated:
            try:
                json_body = resp.json()
            except ValueError:
                json_body = None
        return NormalizedResponse(
            request_url=url,
            status=resp.status_code,
            headers=dict(resp.headers),
            content_type=content_type,
            text=text,
            json_body=json_body,
            truncated=truncated,
        )

    @property
    def requests_made(self) -> int:
        return self._limiter.count
