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
    return text
