# src/apex/mutation/engine.py
"""Controlled request mutation with full change recording."""

from __future__ import annotations

from copy import deepcopy
from typing import Any
from urllib.parse import quote

from apex.models.core import Endpoint, MutationRecord, SessionSpec


def fill_path(template: str, values: dict[str, str]) -> tuple[str, list[MutationRecord]]:
    path = template
    records: list[MutationRecord] = []
    for name, value in values.items():
        token = "{" + name + "}"
        if token in path:
            path = path.replace(token, quote(str(value), safe=""))
            records.append(
                MutationRecord(
                    kind="identifier",
                    location="path",
                    field=name,
                    before=token,
                    after=str(value),
                )
            )
    return path, records


def auth_context_mutation(from_session: SessionSpec, to_session: SessionSpec) -> MutationRecord:
    return MutationRecord(
        kind="auth-context",
        location="session",
        field="authentication",
        before=from_session.name,
        after=to_session.name,
        note="request replayed under a different session's credentials",
    )


def mutate_mapping_value(
    values: dict[str, Any], field: str, replacement: Any, location: str
) -> tuple[dict[str, Any], list[MutationRecord]]:
    """Replace one top-level query/header value without mutating the caller's mapping."""
    result = deepcopy(values)
    before = result.get(field)
    result[field] = replacement
    return result, [
        MutationRecord(
            kind="identifier", location=location, field=field,
            before=None if before is None else str(before), after=str(replacement),
        )
    ]


def mutate_json_value(
    body: Any, field_path: list[str], replacement: Any
) -> tuple[Any, list[MutationRecord]]:
    """Replace a nested JSON object value conservatively and record the exact path."""
    if not field_path:
        raise ValueError("field_path cannot be empty")
    result = deepcopy(body)
    node = result
    for part in field_path[:-1]:
        if not isinstance(node, dict) or part not in node:
            raise KeyError(".".join(field_path))
        node = node[part]
    leaf = field_path[-1]
    if not isinstance(node, dict) or leaf not in node:
        raise KeyError(".".join(field_path))
    before = node[leaf]
    node[leaf] = replacement
    return result, [
        MutationRecord(
            kind="identifier", location="json", field=".".join(field_path),
            before=str(before), after=str(replacement),
        )
    ]


def transition_value(field_schema: dict[str, Any], current_value: Any) -> Any | None:
    """Choose a replacement value that observably changes a field's state.

    The value is derived from the field's own schema and its observed
    current value, so the transition is a real state change the owner's
    verification read can confirm: an enum moves to a different member,
    a string becomes a synthetic marker, a number increments, a boolean
    flips. Returns None when no safe replacement can be derived.
    """
    enum_values = field_schema.get("enum")
    if isinstance(enum_values, list) and enum_values:
        for value in enum_values:
            if value != current_value:
                return value
        return enum_values[0]
    field_type = str(field_schema.get("type", "")).lower()
    if field_type == "string":
        return "apex-mutated"
    if field_type in {"integer", "number"}:
        if isinstance(current_value, (int, float)) and not isinstance(current_value, bool):
            return current_value + 1
        return 1
    if field_type == "boolean":
        return not current_value if isinstance(current_value, bool) else True
    return None


def match_single_resource_endpoints(
    endpoints: list[Endpoint], kind: str
) -> list[tuple[Endpoint, str]]:
    """Match GET endpoints that retrieve a single resource of `kind`.

    Heuristic: a single path parameter whose name is identifier-like and whose
    preceding path segment is the plural of the kind (e.g. /orders/{id}).
    """
    plural = f"{kind}s"
    matches: list[tuple[Endpoint, str]] = []
    for ep in endpoints:
        if ep.method.upper() != "GET":
            continue
        path_params = ep.path_parameters()
        if len(path_params) != 1:
            continue
        param = path_params[0]
        segments = [s for s in ep.path.split("/") if s and not s.startswith("{")]
        if not segments:
            continue
        last = segments[-1].lower()
        param_low = param.name.lower()
        if last == plural or param_low == f"{kind}_id" or param_low == f"{kind}id":
            matches.append((ep, param.name))
    return matches
