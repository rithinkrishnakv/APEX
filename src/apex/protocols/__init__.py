"""Additional API protocols (V7): GraphQL and gRPC discovery.

GraphQL surfaces are discovered by introspection (live or from a
researcher-supplied file) and read-only object-access query fields are
replayed across sessions under the same ownership-evidence rules as
REST BOLA. gRPC surfaces are discovered from reflection/descriptor
artifacts into the same operation inventory; APEX bundles no gRPC
transport, so methods are inventoried for manual follow-up and never
invoked. Mutations and subscriptions are likewise inventoried only.
"""

from apex.protocols.graphql import (
    INTROSPECTION_QUERY,
    GraphQLSurface,
    build_query,
    extract_schema,
    field_accessed,
    field_payload,
    introspection_errors,
    load_introspection_file,
    parse_introspection,
    resource_kinds_for,
    variable_value,
)
from apex.protocols.grpc import load_descriptor_file, parse_descriptor
from apex.protocols.inventory import (
    ProtocolArgument,
    ProtocolInventory,
    ProtocolOperation,
    ProtocolReport,
)

__all__ = [
    "INTROSPECTION_QUERY",
    "GraphQLSurface",
    "ProtocolArgument",
    "ProtocolInventory",
    "ProtocolOperation",
    "ProtocolReport",
    "build_query",
    "extract_schema",
    "field_accessed",
    "field_payload",
    "introspection_errors",
    "load_descriptor_file",
    "load_introspection_file",
    "parse_descriptor",
    "parse_introspection",
    "resource_kinds_for",
    "variable_value",
]
