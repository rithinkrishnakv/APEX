# src/apex/config/settings.py
"""Scan configuration with conservative, safe defaults."""

from __future__ import annotations

from pydantic import BaseModel, Field

DEFAULT_DYNAMIC_FIELDS = [
    "timestamp",
    "created_at",
    "updated_at",
    "createdAt",
    "updatedAt",
    "request_id",
    "requestId",
    "trace_id",
    "traceId",
    "nonce",
    "date",
    "server_time",
    "served_at",
    "etag",
]

DEFAULT_IDENTITY_FIELDS = [
    "user_id",
    "userId",
    "owner_id",
    "ownerId",
    "account_id",
    "accountId",
    "customer_id",
    "customerId",
    "tenant_id",
    "tenantId",
    "organization_id",
]

DEFAULT_IGNORED_FIELDS = ["request_id", "trace_id", "nonce", "served_at"]

ID_PARAM_HINTS = [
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
]


DEFAULT_PRIVILEGED_ROLES = [
    "admin",
    "administrator",
    "superuser",
    "root",
    "operator",
    "manager",
    "system",
]

DEFAULT_ROLE_FIELDS = ["role", "user_role", "account_role", "roles"]

DEFAULT_TENANT_FIELDS = [
    "tenant_id",
    "tenantId",
    "organization_id",
    "organizationId",
    "org_id",
    "orgId",
    "workspace_id",
    "workspaceId",
]


class ScanConfig(BaseModel):
    base_url: str | None = None
    allowed_hosts: list[str] = Field(default_factory=list)
    rate_limit: float = 5.0
    max_requests: int = 500
    timeout: float = 10.0
    concurrency: int = 1
    repeats: int = 3
    max_response_bytes: int = 1_000_000
    output_dir: str = "evidence"
    database_path: str = "apex.db"
    log_level: str = "normal"
    include_secrets: bool = False
    verify_tls: bool = True
    follow_redirects: bool = False
    allowed_impact: list[str] = Field(default_factory=lambda: ["READ_ONLY"])
    dynamic_fields: list[str] = Field(default_factory=lambda: list(DEFAULT_DYNAMIC_FIELDS))
    identity_fields: list[str] = Field(default_factory=lambda: list(DEFAULT_IDENTITY_FIELDS))
    privileged_roles: list[str] = Field(default_factory=lambda: list(DEFAULT_PRIVILEGED_ROLES))
    role_fields: list[str] = Field(default_factory=lambda: list(DEFAULT_ROLE_FIELDS))
    tenant_fields: list[str] = Field(default_factory=lambda: list(DEFAULT_TENANT_FIELDS))
    ignored_fields: list[str] = Field(default_factory=lambda: list(DEFAULT_IGNORED_FIELDS))
    # V4 safe workflow/state mutation. Disabled by default: state-changing
    # requests are only sent when the researcher explicitly opts in, and
    # only against resources the scan itself created (see safety.governor).
    mutation_enabled: bool = False
    mutation_dry_run: bool = False
    mutation_max_cycles: int = 10
    # V8 BOPLA shares the V4 mutation opt-in (own-created resources only).
    property_max_candidates: int = 50
    # V9 token/session confusion: opt-in, supplied sessions only, read-only.
    token_checks_enabled: bool = False
    # V5 authorization invariants. Enabled by default: evaluation is pure
    # analysis over findings the scan already collected — it sends no
    # requests and reclassifies nothing. ``invariant_rules_file`` may
    # point at a JSON array of rule objects (see invariants.rules) to
    # replace the built-in rule set for a scan.
    invariants_enabled: bool = True
    invariant_rules_file: str | None = None
    # V6 cross-finding attack chains. Enabled by default: composition is
    # pure analysis over findings the scan already collected — it sends
    # no requests and reclassifies nothing. ``chain_patterns_file`` may
    # point at a JSON array of pattern objects (see chains.patterns) to
    # replace the built-in pattern set for a scan.
    chains_enabled: bool = True
    chain_patterns_file: str | None = None
    # V7 additional API protocols. GraphQL testing is opt-in by naming
    # the endpoint path on the target host (``graphql_path``); the
    # schema then comes from live introspection, or from
    # ``graphql_introspection_file`` when the target disables
    # introspection. Only read-only object-access query fields are
    # executed — mutations and subscriptions are inventoried, never
    # sent. ``grpc_descriptor_file`` inventories a gRPC surface from a
    # reflection/descriptor artifact; APEX bundles no gRPC transport,
    # so those methods are discovery only.
    graphql_path: str | None = None
    graphql_introspection_file: str | None = None
    grpc_descriptor_file: str | None = None
    sensitive_fields: list[str] = Field(
        default_factory=lambda: [
            "email",
            "password",
            "shipping_address",
            "address",
            "ssn",
            "phone",
            "order_total",
            "total",
            "card",
            "token",
        ]
    )
