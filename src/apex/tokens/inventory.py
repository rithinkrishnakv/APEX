"""Credential inventory and unverified JWT claim parsing (V9).

APEX only ever inspects credentials the researcher supplied in session
files. It never forges, modifies, signs, or brute-forces tokens, and
claim parsing is explicitly unverified: claims are evidence about what
the token *asserts*, acceptance is judged from live responses.
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
from typing import Any

from pydantic import BaseModel, Field

from apex.models.core import SessionSpec

AUTH_HEADER_NAMES = {"authorization", "x-api-key", "x-auth-token", "x-access-token"}


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[:12]


def bearer_token(session: SessionSpec) -> str | None:
    for name, value in session.headers.items():
        if name.lower() == "authorization" and value.lower().startswith("bearer "):
            return value[7:].strip()
    return None


def parse_jwt_claims(token: str) -> dict[str, Any] | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        payload = parts[1] + "=" * (-len(parts[1]) % 4)
        claims = json.loads(base64.urlsafe_b64decode(payload.encode()))
    except (ValueError, UnicodeDecodeError):
        return None
    return claims if isinstance(claims, dict) else None


class SessionAuthInventory(BaseModel):
    session: str
    mechanisms: list[str] = Field(default_factory=list)
    header_names: list[str] = Field(default_factory=list)
    cookie_names: list[str] = Field(default_factory=list)
    fingerprint: str = ""
    is_jwt: bool = False
    issuer: str | None = None
    audience: str | None = None
    expires_at: int | None = None
    expired: bool = False
    subject_matches_identity: bool | None = None
    notes: list[str] = Field(default_factory=list)


class TokenExperiment(BaseModel):
    name: str
    endpoint: str
    session: str
    outcome: str  # held | confusion | inconclusive
    resolved_session: str | None = None
    notes: list[str] = Field(default_factory=list)


class TokenReport(BaseModel):
    inventories: list[SessionAuthInventory] = Field(default_factory=list)
    experiments: list[TokenExperiment] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)

    def summary_lines(self) -> list[str]:
        lines = [
            f"{inv.session}: mechanisms={','.join(inv.mechanisms) or 'none'} "
            f"jwt={inv.is_jwt} expired={inv.expired}"
            for inv in self.inventories
        ]
        lines += [
            f"{exp.name} {exp.endpoint} session={exp.session} outcome={exp.outcome}"
            for exp in self.experiments
        ]
        return lines


def inventory_session(session: SessionSpec, *, now: float | None = None) -> SessionAuthInventory:
    headers = sorted(session.headers)
    cookies = sorted(session.cookies)
    mechanisms: list[str] = []
    if any(h.lower() in AUTH_HEADER_NAMES for h in headers):
        mechanisms.append("header")
    if cookies:
        mechanisms.append("cookie")
    token = bearer_token(session)
    claims = parse_jwt_claims(token) if token else None
    inv = SessionAuthInventory(
        session=session.name, mechanisms=mechanisms, header_names=headers,
        cookie_names=cookies,
        fingerprint=fingerprint(token) if token else "",
        is_jwt=claims is not None,
    )
    if claims is not None:
        inv.issuer = str(claims["iss"]) if claims.get("iss") is not None else None
        aud = claims.get("aud")
        inv.audience = ",".join(map(str, aud)) if isinstance(aud, list) else (
            str(aud) if aud is not None else None)
        exp = claims.get("exp")
        if isinstance(exp, (int, float)):
            inv.expires_at = int(exp)
            inv.expired = int(exp) < int(now if now is not None else time.time())
        subject = claims.get("sub") or claims.get("user_id") or claims.get("uid")
        if subject is not None and session.identity.user_id is not None:
            inv.subject_matches_identity = str(subject) == str(session.identity.user_id)
        inv.notes.append("JWT claims parsed without signature verification (evidence only)")
    return inv
