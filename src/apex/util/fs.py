# src/apex/util/fs.py
"""Filesystem safety helpers (path traversal prevention)."""

from __future__ import annotations

import os
import re

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]")


def safe_name(name: str) -> str:
    """Sanitize a string for safe use as a filename component."""
    cleaned = _SAFE_NAME_RE.sub("_", name)
    cleaned = cleaned.strip(".")
    return cleaned or "unnamed"


def safe_join(base: str, *parts: str) -> str:
    """Join paths and ensure the result stays within base."""
    base_abs = os.path.abspath(base)
    target = os.path.abspath(os.path.join(base_abs, *[safe_name(p) for p in parts]))
    if not target.startswith(base_abs + os.sep) and target != base_abs:
        raise ValueError(f"path traversal attempt blocked: {target}")
    return target
