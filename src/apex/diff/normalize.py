# src/apex/diff/normalize.py
"""Deterministic JSON normalization."""

from __future__ import annotations

import json
from typing import Any

PLACEHOLDER = "<DYNAMIC>"


def normalize(obj: Any, dynamic_fields: set[str]) -> Any:
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if str(k) in dynamic_fields:
                out[k] = PLACEHOLDER
            else:
                out[k] = normalize(v, dynamic_fields)
        return out
    if isinstance(obj, list):
        return [normalize(x, dynamic_fields) for x in obj]
    return obj


def canonical(obj: Any, dynamic_fields: set[str]) -> str:
    return json.dumps(normalize(obj, dynamic_fields), sort_keys=True, separators=(",", ":"))
