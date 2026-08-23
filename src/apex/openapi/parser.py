# src/apex/openapi/parser.py
"""Tolerant OpenAPI 3.x parser.

Handles incomplete specs gracefully: missing schemas, parameters, and
responses are tolerated and defaulted rather than raising.
"""

from __future__ import annotations

from typing import Any

from apex.models.core import Endpoint, Parameter, ParamLocation, ResponseSpec


def _resolve_ref(node: Any, root: dict[str, Any]) -> Any:
    seen = 0
    while isinstance(node, dict) and "$ref" in node and seen < 10:
        ref = node["$ref"]
        if not ref.startswith("#/"):
            return {}
        cur: Any = root
        for part in ref[2:].split("/"):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                return {}
        node = cur
        seen += 1
    return node if isinstance(node, dict) else {}


def parse_openapi(doc: dict[str, Any]) -> list[Endpoint]:
    endpoints: list[Endpoint] = []
    if not isinstance(doc, dict):
        return endpoints
    paths = doc.get("paths", {}) or {}
    if not isinstance(paths, dict):
        return endpoints

    for path, item in paths.items():
        item = _resolve_ref(item, doc)
        if not isinstance(item, dict):
            continue
        shared_params = item.get("parameters", []) or []
        for method in ["get", "post", "put", "patch", "delete", "head", "options"]:
            op = item.get(method)
            op = _resolve_ref(op, doc)
            # ``_resolve_ref(None, ...)`` returns an empty mapping; treating it
            # as an operation would fabricate methods absent from the spec.
            if not isinstance(op, dict) or not op:
                continue
            endpoints.append(_parse_operation(path, method, op, shared_params, doc))
    return endpoints


def _parse_parameters(params: list[Any], doc: dict[str, Any]) -> list[Parameter]:
    out: list[Parameter] = []
    for p in params or []:
        p = _resolve_ref(p, doc)
        if not isinstance(p, dict):
            continue
        loc = str(p.get("in", "query")).lower()
        try:
            location = ParamLocation(loc)
        except ValueError:
            location = ParamLocation.QUERY
        schema = _resolve_ref(p.get("schema", {}), doc)
        out.append(
            Parameter(
                name=str(p.get("name", "")),
                location=location,
                required=bool(p.get("required", False)),
                json_schema=schema if isinstance(schema, dict) else {},
                description=p.get("description"),
            )
        )
    return out


def _parse_responses(responses: dict[str, Any], doc: dict[str, Any]) -> list[ResponseSpec]:
    out: list[ResponseSpec] = []
    if not isinstance(responses, dict):
        return out
    for status, resp in responses.items():
        resp = _resolve_ref(resp, doc)
        if not isinstance(resp, dict):
            continue
        content = resp.get("content", {}) or {}
        content_type = None
        schema: dict[str, Any] = {}
        if isinstance(content, dict) and content:
            content_type = next(iter(content.keys()), None)
            if content_type:
                media = _resolve_ref(content.get(content_type, {}), doc)
                schema = _resolve_ref(media.get("schema", {}), doc)
        out.append(
            ResponseSpec(
                status=str(status),
                content_type=content_type,
                json_schema=schema if isinstance(schema, dict) else {},
            )
        )
    return out


def _parse_operation(
    path: str,
    method: str,
    op: dict[str, Any],
    shared_params: list[Any],
    doc: dict[str, Any],
) -> Endpoint:
    params = _parse_parameters(list(shared_params) + list(op.get("parameters", []) or []), doc)
    request_body: dict[str, Any] = {}
    rb = _resolve_ref(op.get("requestBody", {}), doc)
    if isinstance(rb, dict):
        content = rb.get("content", {}) or {}
        if isinstance(content, dict) and content:
            ct = next(iter(content.keys()))
            media = _resolve_ref(content.get(ct, {}), doc)
            request_body = _resolve_ref(media.get("schema", {}), doc)
    security = op.get("security", []) or []
    return Endpoint(
        path=path,
        method=method.upper(),
        operation_id=op.get("operationId"),
        summary=op.get("summary"),
        tags=list(op.get("tags", []) or []),
        parameters=params,
        request_body_schema=request_body if isinstance(request_body, dict) else {},
        responses=_parse_responses(op.get("responses", {}), doc),
        security=security if isinstance(security, list) else [],
    )
