# src/apex/safety/governor.py
"""Safety policy: impact classification and allowed test classes."""

from __future__ import annotations

from apex.config.settings import ScanConfig
from apex.models.core import Endpoint, ImpactClass
from apex.mutation.engine import fill_path


def endpoint_impact(endpoint: Endpoint) -> ImpactClass:
    m = endpoint.method.upper()
    if m in {"GET", "HEAD", "OPTIONS"}:
        return ImpactClass.READ_ONLY
    if m in {"POST", "PUT", "PATCH"}:
        return ImpactClass.STATE_CHANGING
    if m == "DELETE":
        return ImpactClass.DESTRUCTIVE
    return ImpactClass.LOW_IMPACT


def is_allowed(endpoint: Endpoint, config: ScanConfig) -> bool:
    return endpoint_impact(endpoint).value in config.allowed_impact


def build_safe_url(base_url: str, template: str, values: dict[str, str]) -> str:
    path, _ = fill_path(template, values)
    return base_url.rstrip("/") + path
