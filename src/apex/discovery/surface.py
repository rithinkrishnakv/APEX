# src/apex/discovery/surface.py
"""Deterministic attack-surface classification."""

from __future__ import annotations

from apex.config.settings import ID_PARAM_HINTS
from apex.discovery.resources import looks_like_identifier_name
from apex.models.core import Endpoint, ImpactClass, SurfaceCandidate

_ADMIN_HINTS = ["admin", "internal", "manage", "management", "root", "superuser"]


def classify_impact(endpoint: Endpoint) -> ImpactClass:
    m = endpoint.method.upper()
    if m in {"GET", "HEAD", "OPTIONS"}:
        return ImpactClass.READ_ONLY
    if m in {"POST", "PUT", "PATCH"}:
        return ImpactClass.STATE_CHANGING
    if m == "DELETE":
        return ImpactClass.DESTRUCTIVE
    return ImpactClass.LOW_IMPACT


def discover_surface(endpoints: list[Endpoint]) -> list[SurfaceCandidate]:
    candidates: list[SurfaceCandidate] = []
    for ep in endpoints:
        reasons: list[str] = []
        score = 0
        id_params = []

        for p in ep.path_parameters():
            if looks_like_identifier_name(p.name):
                id_params.append(p)
                score += 3
                reasons.append(f"path parameter '{p.name}' looks like an identifier")
        for p in ep.parameters:
            if p.location.value == "query" and looks_like_identifier_name(p.name):
                score += 1
                reasons.append(f"query parameter '{p.name}' looks like an identifier")

        low_path = ep.path.lower()
        if any(h in low_path for h in _ADMIN_HINTS):
            score += 2
            reasons.append("path suggests administrative functionality")
        for hint in ID_PARAM_HINTS:
            if f"/{hint}" in low_path or low_path.endswith(f"/{hint}s"):
                reasons.append(f"path references resource '{hint}'")
                break

        impact = classify_impact(ep)
        if impact != ImpactClass.READ_ONLY:
            reasons.append(f"non-read-only method {ep.method} (impact={impact.value})")

        if score > 0 or reasons:
            candidates.append(
                SurfaceCandidate(
                    endpoint=ep,
                    score=score,
                    reasons=sorted(set(reasons)),
                    identifier_params=id_params,
                    impact=impact,
                )
            )
    candidates.sort(key=lambda c: (-c.score, c.endpoint.path))
    return candidates
