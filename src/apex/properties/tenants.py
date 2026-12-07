"""Tenant identity and cross-tenant evidence analysis.

Tenant identity comes only from researcher-supplied session metadata
(``identity.tenant_id``) and the tenant fields configured for the scan.
APEX never infers a tenant boundary from an observed response or status
code: the boundary is an input to an experiment, not a conclusion from
one. The evidence a response carries — tenant field values naming a
tenant other than the actor's — is what the V3 rules judge.
"""

from __future__ import annotations

from typing import Any

from apex.models.core import SessionSpec
from apex.models.findings import TenantEvidenceModel


def tenant_of(session: SessionSpec) -> str | None:
    """The session's declared tenant, or None when it declares none."""
    tenant = (session.identity.tenant_id or "").strip()
    return tenant or None


def find_tenant_values(node: Any, tenant_fields: list[str]) -> tuple[str | None, list[str]]:
    """Collect scalar values of tenant fields anywhere in a response body.

    Mirrors the ownership/role field walks: the first tenant field found
    names the evidence field, while every distinct value is collected, so
    a list response mixing several tenants' records is visible in full.
    """
    wanted = {field.lower() for field in tenant_fields}
    values: list[str] = []
    field_found: str | None = None

    def walk(current: Any) -> None:
        nonlocal field_found
        if isinstance(current, dict):
            for key, value in current.items():
                if (
                    str(key).lower() in wanted
                    and value is not None
                    and not isinstance(value, (dict, list))
                    and str(value) not in values
                ):
                    if field_found is None:
                        field_found = str(key)
                    values.append(str(value))
                walk(value)
        elif isinstance(current, list):
            for item in current:
                walk(item)

    walk(node or {})
    return field_found, values


def analyze_tenant_evidence(
    json_body: Any,
    tenant_fields: list[str],
    sessions: list[SessionSpec],
    actor_session: str,
) -> TenantEvidenceModel:
    """Judge which tenants a response's tenant fields name, relative to the actor.

    ``foreign_values`` are observed tenant values other than the actor's
    own tenant. Confidence is high only when a foreign value matches a
    configured session's declared tenant — an explicit identity binding,
    not a guess. Foreign values matching no configured session are
    reported but stay low-confidence: the response carries tenant fields
    APEX cannot attribute. A response whose tenant fields name only the
    actor's own tenant carries no cross-tenant evidence at all.
    """
    actor = next((s for s in sessions if s.name == actor_session), None)
    actor_tenant = tenant_of(actor) if actor is not None else None
    field, values = find_tenant_values(json_body, tenant_fields)
    if field is None:
        return TenantEvidenceModel(
            tenant_field=None,
            observed_values=[],
            foreign_values=[],
            matches_sessions=[],
            confidence="none",
            notes=["no tenant field found in response"],
        )
    foreign = [v for v in values if v != actor_tenant]
    matched = sorted({s.name for s in sessions if tenant_of(s) in values})
    foreign_known = any(
        tenant_of(s) is not None and tenant_of(s) in foreign
        for s in sessions
        if s.name != actor_session
    )
    if not foreign:
        return TenantEvidenceModel(
            tenant_field=field,
            observed_values=values,
            foreign_values=[],
            matches_sessions=matched,
            confidence="none",
            notes=[f"tenant field '{field}' names only the actor's own tenant"],
        )
    notes = [f"tenant field '{field}' values: {', '.join(values)}"]
    if foreign_known:
        notes.append("response carries tenant values of another configured session")
    else:
        notes.append("foreign tenant values match no configured session")
    return TenantEvidenceModel(
        tenant_field=field,
        observed_values=values,
        foreign_values=foreign,
        matches_sessions=matched,
        confidence="high" if foreign_known else "low",
        notes=notes,
    )
