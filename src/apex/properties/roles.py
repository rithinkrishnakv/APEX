"""Role-boundary expectation matrix and role evidence analysis.

The matrix is built only from researcher-supplied session identity
metadata, privilege roles in the scan configuration, and security scopes
declared in the specification. It records what the researcher *expects*
each session's role boundary to be. APEX never derives an expectation
from an observed response or status code: an expectation is an input to
an experiment, not a conclusion from one.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from apex.discovery.functions import declared_scopes
from apex.models.core import FunctionCandidate, SessionSpec

_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")


class RoleExpectation(str, Enum):
    PRIVILEGED = "PRIVILEGED"
    UNPRIVILEGED = "UNPRIVILEGED"
    UNKNOWN = "UNKNOWN"


@dataclass
class RoleMatrixCell:
    """One session's expected boundary for one function-level endpoint."""

    session: str
    method: str
    endpoint: str
    expectation: RoleExpectation
    basis: list[str] = field(default_factory=list)


@dataclass
class RoleMatrix:
    cells: dict[tuple[str, str, str], RoleMatrixCell] = field(default_factory=dict)

    def cell_for(self, session_name: str, method: str, path: str) -> RoleMatrixCell | None:
        return self.cells.get((session_name, method.upper(), path))


def _scope_matches_role(scope: str, role: str) -> bool:
    tokens = [token for token in _TOKEN_SPLIT_RE.split(scope.lower()) if token]
    return role in tokens


def _expectation_for(
    session: SessionSpec, candidate: FunctionCandidate, privileged_roles: set[str]
) -> RoleMatrixCell:
    role = (session.identity.role or "").strip().lower()
    endpoint = candidate.endpoint
    if not role:
        return RoleMatrixCell(
            session=session.name,
            method=endpoint.method,
            endpoint=endpoint.path,
            expectation=RoleExpectation.UNKNOWN,
            basis=["session declares no role metadata"],
        )
    for scope in declared_scopes(endpoint):
        if _scope_matches_role(scope, role):
            return RoleMatrixCell(
                session=session.name,
                method=endpoint.method,
                endpoint=endpoint.path,
                expectation=RoleExpectation.PRIVILEGED,
                basis=[f"declared security scope '{scope}' matches session role '{role}'"],
            )
    if role in privileged_roles:
        return RoleMatrixCell(
            session=session.name,
            method=endpoint.method,
            endpoint=endpoint.path,
            expectation=RoleExpectation.PRIVILEGED,
            basis=[f"session role '{role}' is a configured privileged role"],
        )
    return RoleMatrixCell(
        session=session.name,
        method=endpoint.method,
        endpoint=endpoint.path,
        expectation=RoleExpectation.UNPRIVILEGED,
        basis=[f"session role '{role}' is not privileged and no declared scope matches it"],
    )


def build_role_matrix(
    sessions: list[SessionSpec],
    candidates: list[FunctionCandidate],
    privileged_roles: list[str],
) -> RoleMatrix:
    """Build the session x function expectation matrix from identity metadata."""
    privileged = {role.strip().lower() for role in privileged_roles if role.strip()}
    matrix = RoleMatrix()
    for candidate in candidates:
        for session in sessions:
            cell = _expectation_for(session, candidate, privileged)
            matrix.cells[(cell.session, cell.method.upper(), cell.endpoint)] = cell
    return matrix


def find_role_values(node: Any, role_fields: list[str]) -> list[str]:
    """Collect scalar values of role fields anywhere in a response body.

    Mirrors the ownership field walk: role fields in a response are
    evidence about the role the API itself applied, which can corroborate
    or contradict the session's declared role metadata.
    """
    wanted = {field.lower() for field in role_fields}
    values: list[str] = []

    def walk(current: Any) -> None:
        if isinstance(current, dict):
            for key, value in current.items():
                if (
                    str(key).lower() in wanted
                    and value is not None
                    and not isinstance(value, (dict, list))
                    and str(value) not in values
                ):
                    values.append(str(value))
                walk(value)
        elif isinstance(current, list):
            for item in current:
                walk(item)

    walk(node or {})
    return values
