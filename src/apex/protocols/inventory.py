"""Protocol operation inventory: the V7 surface model.

REST/OpenAPI gave APEX endpoints; GraphQL and gRPC give it operations.
Both are mapped into one inventory shape — protocol, operation name and
kind, declared arguments, return type, and the deterministic signals
APEX found in the schema — so the rest of the engine (sessions,
ownership evidence, findings, invariants, chains) keeps working on the
same evidence model regardless of transport.

An inventory is discovery, not a verdict: ``testable`` says only that
APEX can run a safe, read-only cross-session experiment against the
operation under its invariants. Mutations, subscriptions, and gRPC
methods are inventoried with the reason they are not executed, never
silently dropped and never claimed safe.
"""

from __future__ import annotations

from pydantic import BaseModel, Field

# Words that mark an operation as privileged in its declared name or
# description. These are specification signals only, mirroring the V2
# function-discovery hints; they say nothing about live behaviour.
PRIVILEGED_OPERATION_HINTS = {
    "admin",
    "administration",
    "audit",
    "bulk",
    "export",
    "internal",
    "manage",
    "management",
    "moderation",
    "ops",
    "operations",
    "root",
    "superuser",
    "system",
}


class ProtocolArgument(BaseModel):
    """One declared argument / input field of a protocol operation."""

    name: str
    type_name: str = ""
    required: bool = False


class ProtocolOperation(BaseModel):
    """One operation discovered on a non-REST protocol surface."""

    protocol: str  # "graphql" or "grpc"
    name: str
    kind: str  # query / mutation / subscription / unary / *_streaming
    arguments: list[ProtocolArgument] = Field(default_factory=list)
    return_type: str = ""
    # Candidate known-resource kinds this operation can address, derived
    # deterministically from the operation and argument names.
    resource_kinds: list[str] = Field(default_factory=list)
    resource_argument: str | None = None
    signals: list[str] = Field(default_factory=list)
    testable: bool = False
    notes: list[str] = Field(default_factory=list)

    def describe(self) -> str:
        args = ", ".join(
            f"{arg.name}: {arg.type_name}"
            + ("!" if arg.required and not arg.type_name.endswith("!") else "")
            for arg in self.arguments
        )
        marker = "testable" if self.testable else "inventory only"
        return f"[{self.protocol}] {self.kind} {self.name}({args}) -> {self.return_type} ({marker})"


class ProtocolInventory(BaseModel):
    """The operations discovered on one protocol surface."""

    protocol: str
    source: str  # where the schema came from: introspection, file, descriptor…
    endpoint: str = ""
    services: list[str] = Field(default_factory=list)
    operations: list[ProtocolOperation] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)

    @property
    def testable_operations(self) -> list[ProtocolOperation]:
        return [operation for operation in self.operations if operation.testable]


class ProtocolReport(BaseModel):
    """Second-layer record of the protocol surfaces a scan examined.

    ``experiments`` counts the cross-session replays actually run;
    findings themselves live in the scan's finding list under the same
    types as REST findings, with protocol evidence attached.
    """

    inventories: list[ProtocolInventory] = Field(default_factory=list)
    experiments: int = 0
    notes: list[str] = Field(default_factory=list)

    def summary_lines(self) -> list[str]:
        lines: list[str] = []
        for inventory in self.inventories:
            lines.append(
                f"{inventory.protocol} surface from {inventory.source}: "
                f"{len(inventory.operations)} operation(s), "
                f"{len(inventory.testable_operations)} testable"
            )
            for operation in inventory.operations:
                lines.append(f"  {operation.describe()}")
                for note in operation.notes:
                    lines.append(f"    note: {note}")
            for note in inventory.notes:
                lines.append(f"  note: {note}")
        lines.append(f"{self.experiments} cross-session protocol experiment(s) run")
        for note in self.notes:
            lines.append(f"note: {note}")
        return lines
