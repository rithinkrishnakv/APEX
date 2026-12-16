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
            trust_env=config.trust_env,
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
        """Execute one request under budget, rate limit, and size cap.

        Retries are deliberately narrow (enterprise hardening): only
        idempotent methods (GET/HEAD/OPTIONS), only on transport errors
        or 429/503, at most ``max_retries`` times, honouring a capped
        Retry-After. State-changing requests are never retried — a
        retry could duplicate a create the server already applied.
        Every attempt counts against the request budget.
        """
        self._check_host(url)
        idempotent = method.upper() in {"GET", "HEAD", "OPTIONS"}
        attempt = 0
        while True:
            self._limiter.acquire()
            try:
                with self._client.stream(
                    method, url, headers=headers or {}, params=params or None,
                    json=json_body,
                ) as resp:
                    raw = b""
                    truncated = False
                    for chunk in resp.iter_bytes():
                        raw += chunk
                        if len(raw) > self._config.max_response_bytes:
                            truncated = True
                            raw = raw[: self._config.max_response_bytes]
                            break
                    status = resp.status_code
                    resp_headers = dict(resp.headers)
                    content_type = resp.headers.get("content-type")
            except httpx.HTTPError as exc:
                if idempotent and attempt < self._config.max_retries:
                    attempt += 1
                    time.sleep(min(0.5 * attempt, 2.0))
                    continue
                return NormalizedResponse(
                    request_url=url, status=0, headers={}, content_type=None,
                    text="", json_body=None, error=str(exc),
                )
            if (idempotent and status in {429, 503}
                    and attempt < self._config.max_retries):
                attempt += 1
                retry_after = resp_headers.get("retry-after", "")
                delay = min(float(retry_after), 5.0) if retry_after.isdigit() else 0.5 * attempt
                time.sleep(delay)
                continue
            break
        text = raw.decode("utf-8", errors="replace")
        json_body = None
        if content_type and "json" in content_type and not truncated:
            try:
                import json as _json
                json_body = _json.loads(text)
            except ValueError:
                json_body = None
        return NormalizedResponse(
            request_url=url, status=status, headers=resp_headers,
            content_type=content_type, text=text, json_body=json_body,
            truncated=truncated,
        )

    @property
    def requests_made(self) -> int:
        return self._limiter.count
