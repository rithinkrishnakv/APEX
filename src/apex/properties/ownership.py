# src/apex/properties/ownership.py
"""Ownership evidence extraction from responses."""

from __future__ import annotations

from typing import Any

from apex.models.core import Identity, SessionSpec
from apex.models.findings import OwnershipEvidenceModel


def _find_owner_field(node: Any, owner_fields: list[str]) -> tuple[str | None, str | None]:
    if isinstance(node, dict):
        for field in owner_fields:
            if field in node and node[field] is not None and not isinstance(node[field], (dict, list)):
                return field, str(node[field])
        for v in node.values():
            f, val = _find_owner_field(v, owner_fields)
            if f is not None:
                return f, val
    elif isinstance(node, list):
        for item in node:
            f, val = _find_owner_field(item, owner_fields)
            if f is not None:
                return f, val
    return None, None


def _identity_matches(field: str, value: str, identity: Identity) -> bool:
    candidates = {
        "user_id": identity.user_id,
        "userid": identity.user_id,
        "owner_id": identity.user_id,
        "ownerid": identity.user_id,
        "account_id": identity.account_id,
        "accountid": identity.account_id,
        "customer_id": identity.user_id,
        "tenant_id": identity.tenant_id,
        "tenantid": identity.tenant_id,
        "organization_id": identity.tenant_id,
    }
    expected = candidates.get(field.lower())
    return expected is not None and str(expected) == value


def analyze_ownership(
    json_body: Any,
    owner_fields: list[str],
    sessions: list[SessionSpec],
) -> OwnershipEvidenceModel:
    field, value = _find_owner_field(json_body or {}, owner_fields)
    if field is None or value is None:
        return OwnershipEvidenceModel(
            owner_field=None,
            owner_value=None,
            matches_session=None,
            confidence="none",
            notes=["no owner field found in response"],
        )

    matched: str | None = None
    for s in sessions:
        if _identity_matches(field, value, s.identity):
            matched = s.name
            break

    return OwnershipEvidenceModel(
        owner_field=field,
        owner_value=value,
        matches_session=matched,
        confidence="high" if matched else "low",
        notes=[f"owner field '{field}' = '{value}'"],
    )
