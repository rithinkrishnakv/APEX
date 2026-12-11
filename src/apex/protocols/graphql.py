"""GraphQL surface discovery and read-only operation construction (V7).

The schema comes from introspection — live, against the researcher's
authorized target, or from a researcher-supplied introspection JSON
file when the target disables introspection. Every root field is
inventoried (queries, mutations, subscriptions), but only one shape is
ever executed: a *query* field taking exactly one required ID-like
argument, addressed with a researcher-supplied known resource, whose
return type has selectable scalar fields. That is the GraphQL analogue
of the V1 read-only GET resource replay, and it keeps every invariant:

- mutations and subscriptions are inventoried, never sent — a GraphQL
  mutation is state-changing by definition, whatever its name suggests;
- the transport is an HTTP POST, but the operation is a query, which
  GraphQL semantics define as read-only; the safety governor gates on
  the operation kind, not the transport method;
- access is judged on the returned ``data`` payload and ownership
  evidence, never on the HTTP status alone — GraphQL servers routinely
  answer ``200`` with ``data: {field: null}`` and an ``errors`` array
  for a denied field, and that is the boundary working, not a leak.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from apex.protocols.inventory import (
    PRIVILEGED_OPERATION_HINTS,
    ProtocolArgument,
    ProtocolInventory,
    ProtocolOperation,
)

INTROSPECTION_QUERY = """
query ApexIntrospection {
  __schema {
    queryType { name }
    mutationType { name }
    subscriptionType { name }
    types {
      name
      kind
      description
      fields(includeDeprecated: true) {
        name
        description
        args {
          name
          description
          type { ...ApexTypeRef }
          defaultValue
        }
        type { ...ApexTypeRef }
        isDeprecated
        deprecationReason
      }
      inputFields {
        name
        type { ...ApexTypeRef }
        defaultValue
      }
      enumValues { name }
      possibleTypes { name }
    }
  }
}
fragment ApexTypeRef on __Type {
  kind
  name
  ofType {
    kind
    name
    ofType {
      kind
      name
      ofType {
        kind
        name
        ofType {
          kind
          name
          ofType {
            kind
            name
            ofType { kind name }
          }
        }
      }
    }
  }
}
""".strip()

_SCALAR_KINDS = {"SCALAR", "ENUM"}
_OBJECT_KINDS = {"OBJECT", "INTERFACE"}
_MAX_SELECTION_FIELDS = 25
_CAMEL_SPLIT_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_FIELD_PREFIXES = ("get", "fetch", "find", "query", "load", "read")


def load_introspection_file(path: str | Path) -> dict[str, Any]:
    """Load a researcher-supplied GraphQL introspection JSON document."""
    introspection_path = Path(path)
    try:
        if introspection_path.stat().st_size > 10_000_000:
            raise ValueError("GraphQL introspection file exceeds 10 MiB safety limit")
        data = json.loads(introspection_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot load GraphQL introspection file {introspection_path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"GraphQL introspection file {introspection_path} must contain a JSON object")
    return data


def extract_schema(payload: Any) -> dict[str, Any] | None:
    """Return the ``__schema`` object from an introspection payload, if any.

    Accepts the live response shape (``{"data": {"__schema": …}}``), a
    bare ``{"__schema": …}``, and the ``{"data": …}``-less exports some
    tooling produces. ``None`` means the payload carries no schema —
    for a live response that usually means introspection is disabled,
    which is reported as such, never as an empty (safe) surface.
    """
    if not isinstance(payload, dict):
        return None
    candidates = [payload, payload.get("data")]
    for candidate in candidates:
        if isinstance(candidate, dict):
            schema = candidate.get("__schema")
            if isinstance(schema, dict) and isinstance(schema.get("types"), list):
                return schema
    return None


def introspection_errors(payload: Any) -> list[str]:
    """Error messages from a GraphQL response payload, if it carries any."""
    if not isinstance(payload, dict):
        return []
    errors = payload.get("errors")
    if not isinstance(errors, list):
        return []
    messages: list[str] = []
    for error in errors:
        if isinstance(error, dict) and error.get("message"):
            messages.append(str(error["message"]))
        elif error:
            messages.append(str(error))
    return messages


def _render_type(type_ref: Any) -> str:
    if not isinstance(type_ref, dict):
        return ""
    kind = type_ref.get("kind")
    if kind == "NON_NULL":
        return _render_type(type_ref.get("ofType")) + "!"
    if kind == "LIST":
        return "[" + _render_type(type_ref.get("ofType")) + "]"
    return str(type_ref.get("name") or "")


def _named_type(type_ref: Any) -> tuple[str, str]:
    """Unwrap NON_NULL/LIST wrappers to the named type and its kind."""
    current = type_ref
    while isinstance(current, dict) and current.get("kind") in {"NON_NULL", "LIST"}:
        current = current.get("ofType")
    if not isinstance(current, dict):
        return "", ""
    return str(current.get("name") or ""), str(current.get("kind") or "")


def _is_required(argument: dict[str, Any]) -> bool:
    type_ref = argument.get("type")
    return (
        isinstance(type_ref, dict)
        and type_ref.get("kind") == "NON_NULL"
        and argument.get("defaultValue") is None
    )


def _is_id_like(argument: ProtocolArgument) -> bool:
    name = argument.name.lower()
    named = argument.type_name.strip("[]!").lower()
    return name == "id" or name.endswith("_id") or name.endswith("id") or named == "id"


def _tokens(name: str) -> list[str]:
    spaced = _CAMEL_SPLIT_RE.sub(" ", name.replace("_", " "))
    return [token.lower() for token in spaced.split() if token]


def resource_kinds_for(field_name: str, argument_name: str | None) -> list[str]:
    """Candidate known-resource kinds an operation can address.

    Deterministic name evidence only: ``order(id:)`` addresses ``order``,
    ``secureOrder(orderId:)`` addresses ``order`` (and ``secureorder``),
    ``getOrderById(id:)`` addresses ``order``. Matching against the
    researcher's known resources is conservative — no match, no test.
    """
    kinds: list[str] = []

    def add(kind: str) -> None:
        if kind and kind not in kinds:
            kinds.append(kind)

    if argument_name:
        arg_tokens = [token for token in _tokens(argument_name) if token != "id"]
        if arg_tokens:
            add("".join(arg_tokens))
            add(arg_tokens[-1])
    field_tokens = _tokens(field_name)
    if field_tokens and field_tokens[0] in _FIELD_PREFIXES:
        field_tokens = field_tokens[1:]
    if len(field_tokens) >= 2 and field_tokens[-2:] == ["by", "id"]:
        field_tokens = field_tokens[:-2]
    if field_tokens:
        add("".join(field_tokens))
        add(field_tokens[-1])
    return kinds


def _selection_fields(
    type_name: str, types_by_name: dict[str, dict[str, Any]], depth: int = 0
) -> list[str]:
    """Selectable scalar/enum fields of an object type, bounded and safe.

    Fields with required arguments are skipped (APEX never invents
    argument values), nested objects are expanded one level so nested
    ownership fields stay visible to the evidence analysis, and the
    total is capped. An empty result means the operation cannot be
    tested without guessing a selection set.
    """
    type_def = types_by_name.get(type_name)
    if not type_def or type_def.get("kind") not in _OBJECT_KINDS:
        return []
    fields = type_def.get("fields")
    if not isinstance(fields, list):
        return []
    # Identity/ownership-shaped fields first: they carry the evidence.
    def priority(field: dict[str, Any]) -> int:
        name = str(field.get("name") or "").lower()
        if name == "id":
            return 0
        if any(hint in name for hint in ("user", "owner", "account", "tenant", "org")):
            return 1
        return 2

    selections: list[str] = []
    for field in sorted(
        (f for f in fields if isinstance(f, dict) and f.get("name")),
        key=lambda f: (priority(f), str(f.get("name"))),
    ):
        if len(selections) >= _MAX_SELECTION_FIELDS:
            break
        name = str(field["name"])
        if name.startswith("__"):
            continue
        args = field.get("args")
        if isinstance(args, list) and any(
            isinstance(arg, dict) and _is_required(arg) for arg in args
        ):
            continue
        named, kind = _named_type(field.get("type"))
        if kind in _SCALAR_KINDS:
            selections.append(name)
        elif kind in _OBJECT_KINDS and depth == 0:
            nested = _selection_fields(named, types_by_name, depth=depth + 1)
            if nested:
                selections.append(f"{name} {{ {' '.join(nested)} }}")
    return selections


class GraphQLSurface:
    """A parsed GraphQL schema: inventory plus testable operation plans."""

    def __init__(self, inventory: ProtocolInventory, selections: dict[str, list[str]]) -> None:
        self.inventory = inventory
        self._selections = selections

    def selection_for(self, operation: ProtocolOperation) -> list[str]:
        return self._selections.get(operation.name, [])


def parse_introspection(payload: Any, *, source: str, endpoint: str = "") -> GraphQLSurface:
    """Build the operation inventory from an introspection payload.

    Raises ``ValueError`` when the payload carries no schema, so a
    disabled-introspection response can never masquerade as an empty
    surface.
    """
    schema = extract_schema(payload)
    if schema is None:
        errors = introspection_errors(payload)
        detail = f": {'; '.join(errors)}" if errors else ""
        raise ValueError(f"GraphQL introspection payload carries no __schema{detail}")
    types = [t for t in schema.get("types", []) if isinstance(t, dict) and t.get("name")]
    types_by_name = {str(t["name"]): t for t in types}

    roots: list[tuple[str, str]] = []  # (operation kind, root type name)
    for kind, key, fallback in (
        ("query", "queryType", "Query"),
        ("mutation", "mutationType", "Mutation"),
        ("subscription", "subscriptionType", "Subscription"),
    ):
        root = schema.get(key)
        root_name = str(root.get("name")) if isinstance(root, dict) and root.get("name") else fallback
        if root_name in types_by_name:
            roots.append((kind, root_name))

    operations: list[ProtocolOperation] = []
    selections: dict[str, list[str]] = {}
    for kind, root_name in roots:
        fields = types_by_name[root_name].get("fields")
        if not isinstance(fields, list):
            continue
        for field in fields:
            if not isinstance(field, dict) or not field.get("name"):
                continue
            name = str(field["name"])
            if name.startswith("__"):
                continue
            arguments = [
                ProtocolArgument(
                    name=str(arg["name"]),
                    type_name=_render_type(arg.get("type")),
                    required=_is_required(arg),
                )
                for arg in field.get("args", [])
                if isinstance(arg, dict) and arg.get("name")
            ]
            return_named, return_kind = _named_type(field.get("type"))
            signals = [
                f"operation name suggests a privileged function ('{token}')"
                for token in _tokens(name)
                if token in PRIVILEGED_OPERATION_HINTS
            ]
            description = str(field.get("description") or "")
            signals.extend(
                f"operation description suggests a privileged function ('{token}')"
                for token in set(_tokens(description))
                if token in PRIVILEGED_OPERATION_HINTS
            )
            operation = ProtocolOperation(
                protocol="graphql",
                name=name,
                kind=kind,
                arguments=arguments,
                return_type=_render_type(field.get("type")),
                signals=sorted(set(signals)),
            )
            if field.get("isDeprecated"):
                operation.notes.append("declared deprecated in the schema")
            _classify_operation(operation, return_named, return_kind, types_by_name, selections)
            operations.append(operation)

    inventory = ProtocolInventory(
        protocol="graphql", source=source, endpoint=endpoint, operations=operations
    )
    if not operations:
        inventory.notes.append("schema declares no root operations")
    return GraphQLSurface(inventory, selections)


def _classify_operation(
    operation: ProtocolOperation,
    return_named: str,
    return_kind: str,
    types_by_name: dict[str, dict[str, Any]],
    selections: dict[str, list[str]],
) -> None:
    """Decide whether APEX may execute this operation, and say why not."""
    if operation.kind == "mutation":
        operation.notes.append(
            "mutation: inventoried only — GraphQL mutations are state-changing "
            "by definition and APEX never sends them"
        )
        return
    if operation.kind == "subscription":
        operation.notes.append(
            "subscription: inventoried only — APEX does not open subscription streams"
        )
        return
    required = [arg for arg in operation.arguments if arg.required]
    if len(required) != 1 or not _is_id_like(required[0]):
        operation.notes.append(
            "not an object-access query: APEX tests only query fields taking "
            "exactly one required ID-like argument"
        )
        return
    if return_kind not in _OBJECT_KINDS:
        operation.notes.append(
            f"return type '{operation.return_type}' is not an object type; "
            "no ownership evidence could be read from it"
        )
        return
    selection = _selection_fields(return_named, types_by_name)
    if not selection:
        operation.notes.append(
            "return type has no selectable scalar fields without required "
            "arguments; APEX will not guess a selection set"
        )
        return
    operation.resource_argument = required[0].name
    operation.resource_kinds = resource_kinds_for(operation.name, required[0].name)
    operation.testable = True
    selections[operation.name] = selection


def build_query(operation: ProtocolOperation, selection: list[str]) -> tuple[str, str]:
    """Build the read-only query document for a testable operation.

    Returns ``(operation_name, query)``. The resource value travels as a
    variable, never interpolated into the document.
    """
    argument = next(arg for arg in operation.arguments if arg.name == operation.resource_argument)
    operation_name = "Apex" + "".join(token.capitalize() for token in _tokens(operation.name))
    query = (
        f"query {operation_name}(${argument.name}: {argument.type_name}) "
        f"{{ {operation.name}({argument.name}: ${argument.name}) "
        f"{{ {' '.join(selection)} }} }}"
    )
    return operation_name, query


def variable_value(operation: ProtocolOperation, resource_value: str) -> Any:
    """Coerce a known-resource value to the argument's declared type."""
    argument = next(arg for arg in operation.arguments if arg.name == operation.resource_argument)
    named = argument.type_name.strip("[]!").lower()
    if named == "int":
        try:
            return int(resource_value)
        except ValueError:
            return resource_value
    if named == "float":
        try:
            return float(resource_value)
        except ValueError:
            return resource_value
    if named == "boolean":
        return resource_value.lower() in {"true", "1", "yes"}
    return resource_value


def field_payload(response_json: Any, field_name: str) -> Any:
    """The ``data[field]`` payload of a GraphQL response, or ``None``.

    This — not the HTTP status — is the access evidence: a denied field
    commonly returns HTTP 200 with ``data: {field: null}`` plus errors,
    and a partially successful response can carry data alongside errors.
    """
    if not isinstance(response_json, dict):
        return None
    data = response_json.get("data")
    if not isinstance(data, dict):
        return None
    return data.get(field_name)


def field_accessed(status: int, response_json: Any, field_name: str) -> bool:
    """Whether a response actually delivered the field's representation."""
    return 200 <= status < 300 and field_payload(response_json, field_name) is not None
