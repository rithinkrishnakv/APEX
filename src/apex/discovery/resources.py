# src/apex/discovery/resources.py
"""Conservative resource-identifier detection."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

from apex.models.core import Identity, ResourceRef

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_NUMERIC_RE = re.compile(r"^\d+$")

ID_NAME_PATTERNS = [
    "id",
    "uuid",
    "guid",
    "user",
    "account",
    "tenant",
    "organization",
    "org",
    "order",
    "customer",
    "resource",
    "object",
    "item",
    "invoice",
    "profile",
]

_NON_RESOURCE_ID_FIELDS = {
    "request_id", "requestid", "trace_id", "traceid", "correlation_id",
    "correlationid", "event_id", "eventid", "transaction_id", "transactionid",
}

_KIND_STRIP_SUFFIXES = ("_id", "Id", "_uuid", "_guid")


def looks_like_identifier_name(name: str) -> bool:
    low = name.lower()
    if low in _NON_RESOURCE_ID_FIELDS:
        return False
    if low in {"id", "uuid", "guid"}:
        return True
    if low.endswith("_id") or low.endswith("_uuid") or low.endswith("_guid"):
        return True
    # Camel-case fields arrive lowercased here (e.g. ``orderId`` ->
    # ``orderid``). Require a domain hint so words such as ``valid`` do not
    # become identifier candidates.
    return low.endswith(("id", "uuid", "guid")) and any(
        low.startswith(h) for h in ID_NAME_PATTERNS if h not in {"id", "uuid", "guid"}
    )


def infer_kind(name: str) -> str:
    kind = name
    for suf in _KIND_STRIP_SUFFIXES:
        if kind.endswith(suf):
            kind = kind[: -len(suf)]
            break
    kind = re.sub(r"(?<!^)(?=[A-Z])", "_", kind).lower()
    return kind or "object"


def looks_like_identifier_value(value: Any) -> bool:
    if value is None or isinstance(value, bool):
        return False
    s = str(value)
    return bool(_UUID_RE.match(s) or _NUMERIC_RE.match(s)) or (
        isinstance(value, str) and len(s) >= 8 and " " not in s
    )


def extract_resources(
    data: Any,
    owner_session: str,
    identity: Identity,
    source: str,
) -> list[ResourceRef]:
    found: list[ResourceRef] = []
    seen: set[tuple[str, str]] = set()

    def walk(node: Any, path: str) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if looks_like_identifier_name(str(k)) and looks_like_identifier_value(v):
                    kind = infer_kind(str(k))
                    val = str(v)
                    if (kind, val) not in seen:
                        seen.add((kind, val))
                        found.append(
                            ResourceRef(
                                kind=kind,
                                value=val,
                                location=source,
                                owner_session=owner_session,
                                evidence=f"field '{k}' at {path or '$'}",
                            )
                        )
                walk(v, f"{path}.{k}" if path else str(k))
        elif isinstance(node, list):
            for i, item in enumerate(node):
                walk(item, f"{path}[{i}]")

    walk(data, "")
    return found


def known_resources(
    known: Mapping[str, Iterable[str]], owner_session: str
) -> list[ResourceRef]:
    out: list[ResourceRef] = []
    for kind, values in known.items():
        for v in values:
            out.append(
                ResourceRef(
                    kind=kind,
                    value=str(v),
                    location="session-config",
                    owner_session=owner_session,
                    evidence="researcher-provided known resource",
                )
            )
    return out
