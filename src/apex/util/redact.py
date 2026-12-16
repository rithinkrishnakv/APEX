# src/apex/util/redact.py
"""Credential and secret redaction for logs, reports, and evidence."""

from __future__ import annotations

import re
from typing import Any

SENSITIVE_HEADER_PATTERNS = [
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "x-csrf-token",
    "x-session",
    "private-token",
]

SENSITIVE_FIELD_PATTERNS = [
    "password",
    "passwd",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "api_key",
    "apikey",
    "jwt",
    "credential",
    "session_id",
    "cookie",
]

_BEARER_RE = re.compile(r"(?i)bearer\s+[a-z0-9._\-+/=]+")
_JWT_RE = re.compile(r"eyJ[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{4,}")
_KV_RE = re.compile(
    r"(?i)\b(password|passwd|secret|token|api[_-]?key|access_token|refresh_token)"
    r"(\s*[:=]\s*)([^\s&;,\"']+)")
_COOKIE_VALUE_RE = re.compile(r"(?i)(set-cookie:\s*[^=\s]+=\s*)([^;\r\n]+)")


def _is_sensitive_name(name: str) -> bool:
    low = name.lower()
    return any(p in low for p in SENSITIVE_FIELD_PATTERNS)


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in headers.items():
        if any(p in k.lower() for p in SENSITIVE_HEADER_PATTERNS):
            out[k] = "<REDACTED>"
        else:
            out[k] = v
    return out


def redact_json(obj: Any) -> Any:
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if _is_sensitive_name(str(k)):
                out[k] = "<REDACTED>"
            else:
                out[k] = redact_json(v)
        return out
    if isinstance(obj, list):
        return [redact_json(x) for x in obj]
    return obj


def redact_text(text: str) -> str:
    text = _BEARER_RE.sub("Bearer <REDACTED>", text)
    text = _COOKIE_VALUE_RE.sub(r"\1<REDACTED>", text)
    text = _JWT_RE.sub("<REDACTED-JWT>", text)
    text = _KV_RE.sub(r"\1\2<REDACTED>", text)
    return text


def redact_url(url: str) -> str:
    """Redact credential-bearing query parameters and userinfo."""
    from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse
    parsed = urlparse(url)
    query = [
        (k, "<REDACTED>" if _is_sensitive_name(k) else v)
        for k, v in parse_qsl(parsed.query, keep_blank_values=True)
    ]
    netloc = parsed.hostname or ""
    if parsed.port:
        netloc = f"{netloc}:{parsed.port}"
    return urlunparse(parsed._replace(netloc=netloc, query=urlencode(query)))
