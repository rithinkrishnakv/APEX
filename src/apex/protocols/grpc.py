"""gRPC reflection / descriptor discovery (V7).

APEX bundles no gRPC transport — its HTTP client speaks HTTP/1.1 JSON,
and gRPC needs HTTP/2 binary framing plus generated message codecs —
so V7 does not invoke gRPC methods and does not pretend to. What it
does honestly is the discovery half of the reflection workflow: it
parses the artifacts a reflection session produces (a
``FileDescriptorSet`` in JSON form, as emitted by ``protoc``/``buf``
descriptor tooling or saved from a reflection client, a single
``FileDescriptorProto``, or a reflection ``list_services`` response)
into the same operation inventory the GraphQL surface uses, with
method kinds (unary/streaming), input/output types, ID-like input
fields, and privileged-name signals. Every operation is marked
inventory-only with the reason, so the surface is visible in the scan
report for manual follow-up instead of silently absent.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from apex.protocols.inventory import (
    PRIVILEGED_OPERATION_HINTS,
    ProtocolArgument,
    ProtocolInventory,
    ProtocolOperation,
)

_INVENTORY_ONLY_NOTE = (
    "gRPC method: inventoried only — APEX bundles no gRPC transport in V7, "
    "so methods are discovered for manual follow-up, never invoked"
)


def load_descriptor_file(path: str | Path) -> dict[str, Any]:
    """Load a researcher-supplied gRPC descriptor / reflection JSON file."""
    descriptor_path = Path(path)
    try:
        if descriptor_path.stat().st_size > 10_000_000:
            raise ValueError("gRPC descriptor file exceeds 10 MiB safety limit")
        data = json.loads(descriptor_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot load gRPC descriptor file {descriptor_path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"gRPC descriptor file {descriptor_path} must contain a JSON object")
    return data


def _tokens(name: str) -> list[str]:
    spaced = "".join(f" {char}" if char.isupper() else char for char in name.replace("_", " "))
    return [token.lower() for token in spaced.split() if token]


def _message_fields(
    files: list[dict[str, Any]],
) -> dict[str, list[ProtocolArgument]]:
    """Map fully-qualified message names to their declared fields."""
    messages: dict[str, list[ProtocolArgument]] = {}

    def walk(message: dict[str, Any], prefix: str) -> None:
        name = str(message.get("name") or "")
        if not name:
            return
        full_name = f"{prefix}.{name}" if prefix else name
        fields: list[ProtocolArgument] = []
        for field in message.get("field", []):
            if not isinstance(field, dict) or not field.get("name"):
                continue
            type_name = str(field.get("typeName") or field.get("type_name") or field.get("type") or "")
            fields.append(
                ProtocolArgument(name=str(field["name"]), type_name=type_name.lstrip("."))
            )
        messages[full_name] = fields
        for nested in message.get("nestedType", []) or message.get("nested_type", []):
            if isinstance(nested, dict):
                walk(nested, full_name)

    for file_def in files:
        package = str(file_def.get("package") or "")
        for message in file_def.get("messageType", []) or file_def.get("message_type", []):
            if isinstance(message, dict):
                walk(message, package)
    return messages


def _method_kind(method: dict[str, Any]) -> str:
    client = bool(method.get("clientStreaming") or method.get("client_streaming"))
    server = bool(method.get("serverStreaming") or method.get("server_streaming"))
    if client and server:
        return "bidirectional_streaming"
    if client:
        return "client_streaming"
    if server:
        return "server_streaming"
    return "unary"


def parse_descriptor(payload: Any, *, source: str) -> ProtocolInventory:
    """Build the gRPC operation inventory from a descriptor payload.

    Accepts a ``FileDescriptorSet`` JSON object (``{"file": [...]}``),
    a single ``FileDescriptorProto`` (``{"package": …, "service": [...]}``),
    and a reflection ``list_services`` response
    (``{"service": [{"name": "pkg.Service"}]}``) — the last names
    services only, so it yields an inventory with services and an
    explicit note that method shapes need a descriptor.
    """
    if not isinstance(payload, dict):
        raise ValueError("gRPC descriptor payload must be a JSON object")

    files = payload.get("file")
    if isinstance(files, list):
        file_defs = [f for f in files if isinstance(f, dict)]
    elif isinstance(payload.get("service"), list) and payload.get("package") is not None:
        file_defs = [payload]
    elif isinstance(payload.get("service"), list):
        listed_services = [
            str(entry["name"])
            for entry in payload["service"]
            if isinstance(entry, dict) and entry.get("name")
        ]
        return ProtocolInventory(
            protocol="grpc",
            source=source,
            services=listed_services,
            notes=[
                "reflection service list only: method shapes are not known "
                "without a file descriptor, so no operations are inventoried",
                _INVENTORY_ONLY_NOTE,
            ],
        )
    else:
        raise ValueError(
            "gRPC descriptor payload is neither a FileDescriptorSet, a "
            "FileDescriptorProto, nor a reflection service list"
        )

    messages = _message_fields(file_defs)
    services: list[str] = []
    operations: list[ProtocolOperation] = []
    for file_def in file_defs:
        package = str(file_def.get("package") or "")
        for service in file_def.get("service", []) or []:
            if not isinstance(service, dict) or not service.get("name"):
                continue
            service_name = f"{package}.{service['name']}" if package else str(service["name"])
            services.append(service_name)
            for method in service.get("method", []) or []:
                if not isinstance(method, dict) or not method.get("name"):
                    continue
                input_type = str(method.get("inputType") or method.get("input_type") or "").lstrip(".")
                output_type = str(method.get("outputType") or method.get("output_type") or "").lstrip(".")
                arguments = messages.get(input_type, [])
                id_fields = [
                    arg.name
                    for arg in arguments
                    if arg.name.lower() == "id" or arg.name.lower().endswith("_id")
                ]
                signals = [
                    f"method name suggests a privileged function ('{token}')"
                    for token in _tokens(str(method["name"])) + _tokens(str(service["name"]))
                    if token in PRIVILEGED_OPERATION_HINTS
                ]
                operation = ProtocolOperation(
                    protocol="grpc",
                    name=f"{service_name}/{method['name']}",
                    kind=_method_kind(method),
                    arguments=list(arguments),
                    return_type=output_type,
                    resource_argument=id_fields[0] if len(id_fields) == 1 else None,
                    signals=sorted(set(signals)),
                    testable=False,
                    notes=[_INVENTORY_ONLY_NOTE],
                )
                options = method.get("options")
                if isinstance(options, dict) and options.get("deprecated"):
                    operation.notes.append("declared deprecated in the descriptor")
                if id_fields:
                    operation.notes.append(
                        f"input message carries ID-like field(s): {', '.join(id_fields)}"
                    )
                operations.append(operation)

    inventory = ProtocolInventory(
        protocol="grpc", source=source, services=services, operations=operations
    )
    if not operations:
        inventory.notes.append("descriptor declares no service methods")
    return inventory
