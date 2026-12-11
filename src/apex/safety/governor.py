# src/apex/safety/governor.py
"""Safety policy: impact classification and allowed test classes."""

from __future__ import annotations

from apex.config.settings import ScanConfig
from apex.models.core import CreatedResource, Endpoint, ImpactClass
from apex.mutation.engine import fill_path
from apex.mutation.registry import CreatedResourceRegistry


def endpoint_impact(endpoint: Endpoint) -> ImpactClass:
    m = endpoint.method.upper()
    if m in {"GET", "HEAD", "OPTIONS"}:
        return ImpactClass.READ_ONLY
    if m in {"POST", "PUT", "PATCH"}:
        return ImpactClass.STATE_CHANGING
    if m == "DELETE":
        return ImpactClass.DESTRUCTIVE
    return ImpactClass.LOW_IMPACT


def is_allowed(endpoint: Endpoint, config: ScanConfig) -> bool:
    return endpoint_impact(endpoint).value in config.allowed_impact


def is_mutation_endpoint_allowed(endpoint: Endpoint, config: ScanConfig) -> bool:
    """Gate for V4 create/transition requests (POST, PUT, PATCH).

    A state-changing request is only ever sent when the researcher
    explicitly enabled mutation testing. This is deliberately separate
    from ``allowed_impact``: the default read-only policy stays intact,
    and ``--enable-mutation`` is the single explicit opt-in.
    """
    return config.mutation_enabled and endpoint_impact(endpoint) == ImpactClass.STATE_CHANGING


def is_cleanup_allowed(
    endpoint: Endpoint,
    config: ScanConfig,
    registry: CreatedResourceRegistry,
    resource: CreatedResource,
) -> bool:
    """Gate for V4 cleanup requests (DELETE).

    A DELETE is only sent for a resource this scan created itself and
    registered — never for a researcher-supplied known resource, and
    never for a resource another session created outside this scan.
    The registry is the only authority for "ours to delete".
    """
    if not config.mutation_enabled or endpoint_impact(endpoint) != ImpactClass.DESTRUCTIVE:
        return False
    return registry.contains(resource)


def is_graphql_operation_allowed(operation_kind: str, config: ScanConfig) -> bool:
    """Gate for V7 GraphQL requests.

    GraphQL rides on HTTP POST, so the transport method cannot carry
    the safety decision — the operation kind does. Only ``query``
    operations (read-only by GraphQL semantics) may be sent, and only
    when the researcher explicitly named a GraphQL endpoint or
    supplied an introspection file. Mutations are state-changing by
    definition and subscriptions open streams; both are inventoried
    and never executed, whatever they are named.
    """
    if operation_kind != "query":
        return False
    return bool(config.graphql_path or config.graphql_introspection_file)


def build_safe_url(base_url: str, template: str, values: dict[str, str]) -> str:
    path, _ = fill_path(template, values)
    return base_url.rstrip("/") + path
