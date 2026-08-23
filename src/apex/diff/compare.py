# src/apex/diff/compare.py
"""Differential response comparison."""

from __future__ import annotations

from typing import Any

from apex.diff.normalize import canonical
from apex.models.core import NormalizedResponse


def _json_keys(obj: Any) -> set[str]:
    keys: set[str] = set()

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                keys.add(str(k))
                walk(v)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(obj)
    return keys


class DiffResult:
    def __init__(
        self,
        status_equal: bool,
        body_equal: bool,
        structure_equal: bool,
        shared_sensitive: list[str],
        notes: list[str],
    ) -> None:
        self.status_equal = status_equal
        self.body_equal = body_equal
        self.structure_equal = structure_equal
        self.shared_sensitive = shared_sensitive
        self.notes = notes

    @property
    def equivalent(self) -> bool:
        return self.status_equal and self.body_equal


def compare_responses(
    a: NormalizedResponse,
    b: NormalizedResponse,
    dynamic_fields: set[str],
    sensitive_fields: list[str],
) -> DiffResult:
    notes: list[str] = []
    status_equal = a.status == b.status
    if not status_equal:
        notes.append(f"status differs: {a.status} vs {b.status}")

    body_equal = False
    structure_equal = False
    shared_sensitive: list[str] = []

    if a.json_body is not None and b.json_body is not None:
        body_equal = canonical(a.json_body, dynamic_fields) == canonical(b.json_body, dynamic_fields)
        keys_a = _json_keys(a.json_body)
        keys_b = _json_keys(b.json_body)
        structure_equal = keys_a == keys_b
        shared_sensitive = sorted(
            {k for k in keys_a & keys_b if any(s in k.lower() for s in sensitive_fields)}
        )
        if not body_equal and structure_equal:
            notes.append("JSON structure identical, values differ")
    else:
        body_equal = a.text == b.text
        structure_equal = body_equal
        if not body_equal:
            notes.append("non-JSON or unparseable bodies differ")

    return DiffResult(status_equal, body_equal, structure_equal, shared_sensitive, notes)
