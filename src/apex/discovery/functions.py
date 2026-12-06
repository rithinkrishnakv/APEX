"""Function-level (non-resource) endpoint discovery for BFLA testing.

A function-level endpoint invokes an operation — administration, export,
moderation — rather than retrieving a single identified resource. APEX
identifies candidates deterministically from specification evidence:
tags, path segments, operation text, and declared security scopes. The
signals describe what the specification *declares*; they are not evidence
about how the live API behaves, and discovery never sends a request.
"""

from __future__ import annotations

import re

from apex.models.core import Endpoint, FunctionCandidate

# Path segments, tags, and operation words that mark an operation as
# privileged. This extends the administrative hints used by surface
# discovery with action-style segments common on function routes.
PRIVILEGED_HINTS = {
    "admin",
    "administration",
    "audit",
    "bulk",
    "export",
    "internal",
    "manage",
    "management",
    "moderation",
    "ops",
    "operations",
    "root",
    "superuser",
    "system",
}

_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")


def _tokens(text: str) -> list[str]:
    return [token for token in _TOKEN_SPLIT_RE.split(text.lower()) if token]


def declared_scopes(endpoint: Endpoint) -> list[str]:
    """Return every scope name the operation declares in its security block."""
    scopes: list[str] = []
    for requirement in endpoint.security:
        if isinstance(requirement, dict):
            for values in requirement.values():
                if isinstance(values, list):
                    scopes.extend(str(value) for value in values)
    return sorted(set(scopes))


def _scope_signals(scopes: list[str]) -> list[str]:
    signals: list[str] = []
    for scope in scopes:
        if any(token in PRIVILEGED_HINTS for token in _tokens(scope)):
            signals.append(f"declared security scope '{scope}' suggests a privileged function")
    return signals


def privilege_signals(endpoint: Endpoint) -> list[str]:
    """Collect the deterministic privilege signals for one endpoint."""
    signals: list[str] = []
    segments = [part for part in endpoint.path.split("/") if part and not part.startswith("{")]
    for segment in segments:
        if segment.lower() in PRIVILEGED_HINTS:
            signals.append(f"path segment '{segment}' suggests a privileged function")
    for tag in endpoint.tags:
        if any(token in PRIVILEGED_HINTS for token in _tokens(tag)):
            signals.append(f"tag '{tag}' suggests a privileged function")
    text = " ".join(part for part in [endpoint.operation_id, endpoint.summary] if part)
    for token in _tokens(text):
        if token in PRIVILEGED_HINTS:
            signals.append(f"operation text mentions '{token}'")
            break
    signals.extend(_scope_signals(declared_scopes(endpoint)))
    return sorted(set(signals))


def discover_functions(endpoints: list[Endpoint]) -> list[FunctionCandidate]:
    """Return read-only function-level candidates with privilege signals.

    Only GET operations are considered: APEX replays read-only requests
    only, so a state-changing function is out of scope for testing even
    when the specification marks it privileged. Endpoints without any
    privilege signal are ordinary routes and are left to resource tests.
    """
    candidates: list[FunctionCandidate] = []
    for endpoint in endpoints:
        if endpoint.method.upper() != "GET":
            continue
        signals = privilege_signals(endpoint)
        if not signals:
            continue
        candidates.append(
            FunctionCandidate(
                endpoint=endpoint,
                signals=signals,
                scopes=declared_scopes(endpoint),
                requires_resource=bool(endpoint.path_parameters()),
            )
        )
    candidates.sort(key=lambda c: (c.endpoint.path, c.endpoint.method))
    return candidates
