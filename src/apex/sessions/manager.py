# src/apex/sessions/manager.py
"""Session loading and in-memory management.

Secrets live only in memory. On-disk session files are the researcher's
responsibility; the engine never writes credentials back out.
"""

from __future__ import annotations

import json
from pathlib import Path

from apex.models.core import SessionSpec


class SessionManager:
    def __init__(self) -> None:
        self._sessions: dict[str, SessionSpec] = {}

    def load_file(self, path: str | Path) -> SessionSpec:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        spec = SessionSpec.model_validate(raw)
        if spec.name in self._sessions:
            raise ValueError(f"duplicate session name: {spec.name}")
        self._sessions[spec.name] = spec
        return spec

    def add(self, spec: SessionSpec) -> None:
        self._sessions[spec.name] = spec

    def get(self, name: str) -> SessionSpec:
        return self._sessions[name]

    def all(self) -> list[SessionSpec]:
        return list(self._sessions.values())

    def request_headers(self, name: str) -> dict[str, str]:
        s = self._sessions[name]
        headers = dict(s.headers)
        if s.cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in s.cookies.items())
        return headers
