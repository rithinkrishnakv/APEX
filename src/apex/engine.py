"""End-to-end deterministic BOLA scan orchestration."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from apex.chains.engine import ChainReport, compose_chains
from apex.chains.patterns import DEFAULT_CHAIN_PATTERNS, load_chain_patterns
from apex.config.settings import ScanConfig
from apex.diff.compare import compare_responses
from apex.discovery.functions import discover_functions
from apex.discovery.properties import CREDENTIAL_FIELDS, plan_property_tests, submitted_value
from apex.discovery.resources import extract_resources, known_resources
from apex.discovery.surface import discover_surface
from apex.discovery.workflows import plan_workflows
from apex.evidence.store import EvidenceStore
from apex.http.client import BudgetExceeded, HttpClient
from apex.invariants.engine import InvariantReport, evaluate_invariants
from apex.invariants.rules import DEFAULT_INVARIANT_RULES, load_invariant_rules
from apex.models.core import (
    CreatedResource,
    Endpoint,
    FunctionCandidate,
    MutationRecord,
    PreparedRequest,
    ResourceRef,
    SessionSpec,
    WorkflowPlan,
)
from apex.models.findings import (
    Finding,
    FindingType,
    PropertyEvidenceModel,
    ProtocolEvidenceModel,
    TenantEvidenceModel,
    TokenEvidenceModel,
    WorkflowEvidenceModel,
)
from apex.mutation.engine import auth_context_mutation, fill_path, transition_value
from apex.mutation.registry import CreatedResourceRegistry
from apex.openapi.parser import parse_openapi
from apex.properties.ownership import analyze_ownership
from apex.properties.roles import RoleExpectation, build_role_matrix, find_role_values
from apex.properties.tenants import analyze_tenant_evidence, tenant_of
from apex.protocols.graphql import (
    INTROSPECTION_QUERY,
    build_query,
    field_accessed,
    field_payload,
    load_introspection_file,
    parse_introspection,
    variable_value,
)
from apex.protocols.grpc import load_descriptor_file, parse_descriptor
from apex.protocols.inventory import ProtocolInventory, ProtocolReport
from apex.safety.governor import (
    is_allowed,
    is_cleanup_allowed,
    is_graphql_operation_allowed,
    is_mutation_endpoint_allowed,
)
from apex.storage.database import ScanDatabase
from apex.tokens.inventory import TokenExperiment, TokenReport, inventory_session
from apex.verification.bfla import verify_bfla, verify_role_boundary
from apex.verification.bola import verify_bola
from apex.verification.bopla import verify_bopla, verify_property_exposure
from apex.verification.graphql import verify_graphql_access
from apex.verification.tenant import verify_tenant_isolation
from apex.verification.token import verify_token_confusion
from apex.verification.workflow import verify_workflow_mutation


@dataclass
class ScanResult:
    endpoints: list[Endpoint] = field(default_factory=list)
    candidates: int = 0
    function_candidates: int = 0
    tenant_candidates: int = 0
    workflow_candidates: int = 0
    property_candidates: int = 0
    workflow_plans: list[WorkflowPlan] = field(default_factory=list)
    resources: list[ResourceRef] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    requests_made: int = 0
    leftover_resources: list[CreatedResource] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    invariant_report: InvariantReport | None = None
    chain_report: ChainReport | None = None
    protocol_candidates: int = 0
    protocol_report: ProtocolReport | None = None
    token_report: TokenReport | None = None
    scan_id: int | None = None


def load_openapi_file(path: str | Path) -> dict[str, Any]:
    """Load an OpenAPI JSON document with deliberately bounded input size."""
    import json

    spec_path = Path(path)
    if spec_path.stat().st_size > 10_000_000:
        raise ValueError("OpenAPI specification exceeds 10 MiB safety limit")
    data = json.loads(spec_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("OpenAPI specification must be a JSON object")
    version = str(data.get("openapi", ""))
    if not version.startswith("3."):
        raise ValueError("APEX V1 supports OpenAPI 3.x JSON specifications")
    return data


def _endpoint_resource_names(endpoint: Endpoint) -> set[str]:
    parts = [part.lower() for part in endpoint.path.split("/") if part and not part.startswith("{")]
    names: set[str] = set()
    if parts:
        last = parts[-1]
        names.add(last)
        if last.endswith("s"):
            names.add(last[:-1])
    for parameter in endpoint.path_parameters():
        name = parameter.name.lower().replace("_id", "").replace("id", "")
        if name:
            names.add(name)
    return names


def _resources_for_endpoint(resources: list[ResourceRef], endpoint: Endpoint) -> list[ResourceRef]:
    names = _endpoint_resource_names(endpoint)
    selected = [resource for resource in resources if resource.kind.lower() in names]
    # A bare ``id`` is only used when a single known resource exists; that is a
    # conservative fallback for imperfect specs, not broad string substitution.
    if not selected and len(resources) == 1:
        selected = resources
    return selected


def _request_for(
    session: SessionSpec,
    endpoint: Endpoint,
    resource: ResourceRef | None = None,
    json_body: Any | None = None,
) -> PreparedRequest:
    path_values = (
        {parameter.name: resource.value for parameter in endpoint.path_parameters()}
        if resource is not None
        else {}
    )
    path, _ = fill_path(endpoint.path, path_values)
    headers = dict(session.headers)
    if session.cookies:
        # Mirrors SessionManager.request_headers. Session cookies are a documented
        # session field (README session format) but were previously dropped here,
        # so any cookie-authenticated target would silently fail both requests.
        headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in session.cookies.items())
    return PreparedRequest(
        method=endpoint.method,
        url=session.base_url.rstrip("/") + path,
        headers=headers,
        json_body=json_body,
    )


def _graphql_request(
    session: SessionSpec,
    graphql_path: str,
    query: str,
    variables: dict[str, Any],
    operation_name: str,
) -> PreparedRequest:
    """A GraphQL-over-HTTP request under one session's credentials.

    The endpoint is always a path on the session's own target host —
    the same-host invariant the REST passes enforce — never a URL the
    schema or a file could redirect elsewhere.
    """
    headers = dict(session.headers)
    if session.cookies:
        headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in session.cookies.items())
    return PreparedRequest(
        method="POST",
        url=session.base_url.rstrip("/") + graphql_path,
        headers=headers,
        json_body={
            "query": query,
            "variables": variables,
            "operationName": operation_name,
        },
    )


class ApexEngine:
    """Run safe, reproducible cross-session authorization experiments."""

    def __init__(self, config: ScanConfig) -> None:
        self.config = config

    def scan(self, spec: dict[str, Any], sessions: list[SessionSpec]) -> ScanResult:
        if len(sessions) < 2:
            raise ValueError("at least two sessions are required for cross-session testing")
        session_a, session_b = sessions[0], sessions[1]
        if not session_a.base_url or not session_b.base_url:
            raise ValueError("sessions require base_url values")
        hosts = {urlparse(s.base_url).hostname for s in sessions}
        if len(hosts) != 1:
            raise ValueError("cross-session testing requires sessions for the same target host")
        if len({s.name for s in sessions}) != len(sessions):
            raise ValueError("session names must be unique")
        host_a = next(iter(hosts))
        if not self.config.allowed_hosts:
            self.config.allowed_hosts = [host_a or ""]

        endpoints = parse_openapi(spec)
        candidates = [candidate for candidate in discover_surface(endpoints) if is_allowed(candidate.endpoint, self.config)]
        result = ScanResult(endpoints=endpoints, candidates=len(candidates))
        resources = known_resources(session_a.known_resources, session_a.name)
        result.resources.extend(resources)
        client = HttpClient(self.config)
        store = EvidenceStore(self.config.output_dir)
        finding_number = 0
        try:
            for candidate in candidates:
                endpoint = candidate.endpoint
                if endpoint.method != "GET" or not endpoint.path_parameters():
                    continue
                for resource in _resources_for_endpoint(resources, endpoint):
                    original_request = _request_for(session_a, endpoint, resource)
                    test_request = _request_for(session_b, endpoint, resource)
                    try:
                        original = client.request(
                            original_request.method, original_request.url, original_request.headers
                        )
                    except BudgetExceeded as exc:
                        result.warnings.append(str(exc))
                        return result
                    if original.json_body is not None:
                        discovered = extract_resources(
                            original.json_body, session_a.name, session_a.identity, "response"
                        )
                        for item in discovered:
                            if item.key() not in {known.key() for known in resources}:
                                resources.append(item)
                                result.resources.append(item)

                    test_responses = []
                    try:
                        for _ in range(self.config.repeats):
                            test_responses.append(
                                client.request(test_request.method, test_request.url, test_request.headers)
                            )
                    except BudgetExceeded as exc:
                        result.warnings.append(str(exc))
                        return result
                    test = test_responses[0]
                    diff = compare_responses(
                        original, test, set(self.config.dynamic_fields + self.config.ignored_fields),
                        self.config.sensitive_fields,
                    )
                    # Ownership evidence must be checked only against the resource's
                    # actual owner (session A). Passing the full session list would let
                    # a coincidental identity match on session B (the test session)
                    # satisfy `matches_session`, producing a CONFIRMED finding whose
                    # evidence never actually tied the object to A as the spec requires.
                    ownership = analyze_ownership(
                        original.json_body, self.config.identity_fields, [session_a]
                    )
                    state, reason = verify_bola(
                        original.status, [response.status for response in test_responses], ownership, diff
                    )
                    # Denied requests are deliberately not emitted as findings.
                    if state.value == "FALSE_POSITIVE":
                        continue
                    finding_number += 1
                    finding = Finding(
                        finding_id=f"FINDING-{finding_number:04d}", state=state,
                        endpoint=endpoint.path, method=endpoint.method,
                        resource_kind=resource.kind, resource_value=resource.value,
                        owner_session=session_a.name, test_session=session_b.name,
                        observed=f"Session {session_b.name} received HTTP {test.status}",
                        sensitive_fields=diff.shared_sensitive,
                        reproduction_success=sum(200 <= response.status < 300 for response in test_responses),
                        reproduction_total=len(test_responses), ownership=ownership, reason=reason,
                    )
                    mutations = [auth_context_mutation(session_a, session_b)]
                    finding.evidence_dir = str(Path(self.config.output_dir) / finding.finding_id)
                    evidence_dir = store.write(
                        finding, original_request, test_request, original, test, mutations,
                        {"comparison_notes": diff.notes, "candidate_reasons": candidate.reasons},
                    )
                    finding.evidence_dir = str(evidence_dir)
                    result.findings.append(finding)
            finding_number = self._tenant_tests(
                endpoints, sessions, resources, client, store, result, finding_number
            )
            finding_number = self._function_tests(
                endpoints, sessions, resources, client, store, result, finding_number
            )
            finding_number = self._workflow_tests(
                endpoints, sessions, client, store, result, finding_number
            )
            finding_number = self._property_tests(
                endpoints, sessions, client, store, result, finding_number
            )
            finding_number = self._token_tests(
                endpoints, sessions, client, store, result, finding_number
            )
            finding_number = self._protocol_tests(
                sessions, client, store, result, finding_number
            )
            if self.config.invariants_enabled:
                rules = DEFAULT_INVARIANT_RULES
                if self.config.invariant_rules_file:
                    rules = load_invariant_rules(self.config.invariant_rules_file)
                result.invariant_report = evaluate_invariants(result.findings, rules)
            if self.config.chains_enabled:
                patterns = DEFAULT_CHAIN_PATTERNS
                if self.config.chain_patterns_file:
                    patterns = load_chain_patterns(self.config.chain_patterns_file)
                session_tenants: dict[str, str] = {}
                for session in sessions:
                    tenant = tenant_of(session)
                    if tenant is not None:
                        session_tenants[session.name] = tenant
                result.chain_report = compose_chains(
                    result.findings, patterns, session_tenants
                )
        finally:
            result.requests_made = client.requests_made
            client.close()

        database = ScanDatabase(self.config.database_path)
        try:
            scan_id = database.record_scan(session_a.base_url, len(endpoints), result.requests_made)
            result.scan_id = scan_id
            database.record_resources(scan_id, result.resources)
            database.record_findings(scan_id, result.findings)
            if result.invariant_report is not None:
                database.record_invariant_report(scan_id, result.invariant_report)
            if result.chain_report is not None:
                database.record_chain_report(scan_id, result.chain_report)
            if result.protocol_report is not None:
                database.record_protocol_report(scan_id, result.protocol_report)
            if result.token_report is not None:
                database.record_token_report(scan_id, result.token_report)
        finally:
            database.close()
        return result

    def _tenant_tests(
        self,
        endpoints: list[Endpoint],
        sessions: list[SessionSpec],
        resources: list[ResourceRef],
        client: HttpClient,
        store: EvidenceStore,
        result: ScanResult,
        finding_number: int,
    ) -> int:
        """Run V3 cross-tenant resource experiments.

        For every resource, each session whose declared tenant differs
        from the resource owner's tenant replays the owner's request.
        The finding is judged on the tenant fields the actor's response
        carries, not on status codes and not on body equality alone: a
        resource whose representation carries no tenant fields can show
        cross-tenant access but never confirms as a tenant leak, and a
        response naming only the actor's own tenant is the boundary
        working. This is deliberately a separate pass from the BOLA loop:
        one access can violate two properties at once — object ownership
        and tenant isolation — and each finding carries its own evidence.
        Only GET resource endpoints are exercised, mirroring V1.
        """
        candidates = [
            candidate
            for candidate in discover_surface(endpoints)
            if is_allowed(candidate.endpoint, self.config)
        ]
        by_name = {session.name: session for session in sessions}
        tenant_resources = list(resources)
        seen_keys = {resource.key() for resource in tenant_resources}
        for session in sessions:
            for ref in known_resources(session.known_resources, session.name):
                if ref.key() not in seen_keys:
                    seen_keys.add(ref.key())
                    tenant_resources.append(ref)
        dynamic = set(self.config.dynamic_fields + self.config.ignored_fields)

        for candidate in candidates:
            endpoint = candidate.endpoint
            if endpoint.method != "GET" or not endpoint.path_parameters():
                continue
            for resource in _resources_for_endpoint(tenant_resources, endpoint):
                owner = by_name.get(resource.owner_session)
                if owner is None:
                    continue
                owner_tenant = tenant_of(owner)
                if owner_tenant is None:
                    continue
                actors = [
                    session
                    for session in sessions
                    if session.name != owner.name
                    and tenant_of(session) is not None
                    and tenant_of(session) != owner_tenant
                ]
                if not actors:
                    continue
                owner_request = _request_for(owner, endpoint, resource)
                try:
                    owner_response = client.request(
                        owner_request.method, owner_request.url, owner_request.headers
                    )
                except BudgetExceeded as exc:
                    result.warnings.append(str(exc))
                    return finding_number
                for actor in actors:
                    actor_tenant = tenant_of(actor)
                    actor_request = _request_for(actor, endpoint, resource)
                    responses = []
                    try:
                        for _ in range(self.config.repeats):
                            responses.append(
                                client.request(
                                    actor_request.method, actor_request.url, actor_request.headers
                                )
                            )
                    except BudgetExceeded as exc:
                        result.warnings.append(str(exc))
                        return finding_number
                    result.tenant_candidates += 1
                    first = responses[0]
                    statuses = [response.status for response in responses]
                    diff = compare_responses(
                        owner_response, first, dynamic, self.config.sensitive_fields
                    )
                    # Tenant evidence is read only from a successful
                    # response: an enforcement error naming the other
                    # tenant (e.g. a 403 "tenant blue cannot access
                    # tenant red") is the boundary working, not a leak.
                    if 200 <= first.status < 300:
                        tenant_evidence = analyze_tenant_evidence(
                            first.json_body, self.config.tenant_fields, sessions, actor.name
                        )
                    else:
                        tenant_evidence = TenantEvidenceModel(
                            notes=["no successful response to analyze for tenant evidence"]
                        )
                    state, reason = verify_tenant_isolation(
                        owner_response.status, statuses, tenant_evidence, diff,
                        actor_tenant, owner_tenant,
                    )
                    if state.value == "FALSE_POSITIVE":
                        continue
                    finding_number += 1
                    finding = Finding(
                        finding_id=f"FINDING-{finding_number:04d}", type=FindingType.TENANT_ISOLATION,
                        state=state, endpoint=endpoint.path, method=endpoint.method,
                        resource_kind=resource.kind, resource_value=resource.value,
                        owner_session=owner.name, test_session=actor.name,
                        expected="Response tenant fields confined to the actor's own tenant",
                        observed=f"Session {actor.name} (tenant {actor_tenant}) received HTTP {first.status}",
                        sensitive_fields=diff.shared_sensitive,
                        reproduction_success=sum(200 <= s < 300 for s in statuses),
                        reproduction_total=len(responses), tenant=tenant_evidence, reason=reason,
                    )
                    mutations = [auth_context_mutation(owner, actor)]
                    finding.evidence_dir = str(Path(self.config.output_dir) / finding.finding_id)
                    evidence_dir = store.write(
                        finding, owner_request, actor_request, owner_response, first,
                        mutations,
                        {
                            "comparison_notes": diff.notes,
                            "candidate_reasons": candidate.reasons,
                            "owner_tenant": owner_tenant,
                            "actor_tenant": actor_tenant,
                        },
                    )
                    finding.evidence_dir = str(evidence_dir)
                    result.findings.append(finding)
        return finding_number

    def _function_tests(
        self,
        endpoints: list[Endpoint],
        sessions: list[SessionSpec],
        resources: list[ResourceRef],
        client: HttpClient,
        store: EvidenceStore,
        result: ScanResult,
        finding_number: int,
    ) -> int:
        """Run V2 function-level (BFLA) and role-boundary experiments.

        For each privileged function candidate, one reference response is
        taken from a session the role matrix expects to be privileged (or,
        when no session is privileged, from the first session — in which
        case classification caps below CONFIRMED by construction). Every
        other session outside the boundary then replays the function, and
        its responses are evaluated as BFLA evidence first; only when the
        BFLA claim does not hold is the same experiment evaluated for a
        role-boundary contradiction, so one experiment never produces two
        findings claiming the same access in different words.
        """
        candidates = [
            candidate
            for candidate in discover_functions(endpoints)
            if is_allowed(candidate.endpoint, self.config)
        ]
        result.function_candidates = len(candidates)
        matrix = build_role_matrix(sessions, candidates, self.config.privileged_roles)
        dynamic = set(self.config.dynamic_fields + self.config.ignored_fields)

        def expectation_of(session: SessionSpec, candidate: FunctionCandidate) -> RoleExpectation:
            cell = matrix.cell_for(session.name, candidate.endpoint.method, candidate.endpoint.path)
            return cell.expectation if cell is not None else RoleExpectation.UNKNOWN

        for candidate in candidates:
            endpoint = candidate.endpoint
            targets: list[ResourceRef | None] = [None]
            if candidate.requires_resource:
                matched = _resources_for_endpoint(resources, endpoint)
                if not matched:
                    # Parameterized function routes are only exercised with a
                    # known resource, mirroring the conservative BOLA rule.
                    continue
                targets = list(matched)
            for resource in targets:
                reference = next(
                    (s for s in sessions if expectation_of(s, candidate) == RoleExpectation.PRIVILEGED),
                    None,
                )
                baseline_status: int | None = None
                if reference is None:
                    reference = sessions[0]
                reference_request = _request_for(reference, endpoint, resource)
                try:
                    reference_response = client.request(
                        reference_request.method, reference_request.url, reference_request.headers
                    )
                except BudgetExceeded as exc:
                    result.warnings.append(str(exc))
                    return finding_number
                if expectation_of(reference, candidate) == RoleExpectation.PRIVILEGED:
                    baseline_status = reference_response.status
                for actor in sessions:
                    if actor.name == reference.name:
                        continue
                    cell = matrix.cell_for(actor.name, endpoint.method, endpoint.path)
                    expectation = cell.expectation if cell is not None else RoleExpectation.UNKNOWN
                    if expectation == RoleExpectation.PRIVILEGED:
                        continue
                    actor_request = _request_for(actor, endpoint, resource)
                    responses = []
                    try:
                        for _ in range(self.config.repeats):
                            responses.append(
                                client.request(actor_request.method, actor_request.url, actor_request.headers)
                            )
                    except BudgetExceeded as exc:
                        result.warnings.append(str(exc))
                        return finding_number
                    first = responses[0]
                    statuses = [response.status for response in responses]
                    diff = compare_responses(
                        reference_response, first, dynamic, self.config.sensitive_fields
                    )
                    # Ownership is checked against every session here: the
                    # role-boundary question is precisely whether the data
                    # names a session other than the actor.
                    ownership = analyze_ownership(first.json_body, self.config.identity_fields, sessions)
                    role_values = find_role_values(first.json_body, self.config.role_fields)
                    if role_values:
                        ownership.notes.append(
                            f"response role field evidence: {', '.join(role_values)}"
                        )
                    extra = {
                        "comparison_notes": diff.notes,
                        "candidate_signals": candidate.signals,
                        "role_expectation": expectation.value,
                        "role_basis": cell.basis if cell is not None else [],
                    }
                    state, reason = verify_bfla(baseline_status, statuses, diff, expectation.value)
                    finding_type = FindingType.BFLA
                    owner_session = reference.name
                    expected = "Authorization denied"
                    if state.value == "FALSE_POSITIVE":
                        accessed = any(
                            200 <= response.status < 300
                            and (response.json_body not in (None, {}, []) or bool(response.text))
                            for response in responses
                        )
                        state, reason = verify_role_boundary(
                            statuses, ownership, accessed, expectation.value, actor.name
                        )
                        finding_type = FindingType.ROLE_BOUNDARY
                        owner_session = ownership.matches_session or reference.name
                        expected = "Response ownership confined to the actor's session"
                    if state.value == "FALSE_POSITIVE":
                        continue
                    finding_number += 1
                    finding = Finding(
                        finding_id=f"FINDING-{finding_number:04d}", type=finding_type, state=state,
                        endpoint=endpoint.path, method=endpoint.method,
                        resource_kind=resource.kind if resource is not None else "function",
                        resource_value=(
                            resource.value
                            if resource is not None
                            else (endpoint.operation_id or endpoint.path)
                        ),
                        owner_session=owner_session, test_session=actor.name, expected=expected,
                        observed=f"Session {actor.name} received HTTP {first.status}",
                        sensitive_fields=diff.shared_sensitive,
                        reproduction_success=sum(200 <= s < 300 for s in statuses),
                        reproduction_total=len(responses), ownership=ownership, reason=reason,
                    )
                    mutations = [auth_context_mutation(reference, actor)]
                    finding.evidence_dir = str(Path(self.config.output_dir) / finding.finding_id)
                    evidence_dir = store.write(
                        finding, reference_request, actor_request, reference_response, first,
                        mutations, extra,
                    )
                    finding.evidence_dir = str(evidence_dir)
                    result.findings.append(finding)
        return finding_number

    def _workflow_tests(
        self,
        endpoints: list[Endpoint],
        sessions: list[SessionSpec],
        client: HttpClient,
        store: EvidenceStore,
        result: ScanResult,
        finding_number: int,
    ) -> int:
        """Run V4 safe workflow/state-mutation experiments.

        Plans are built from the specification first (dry-run planning):
        with ``mutation_dry_run`` the plans are reported and no
        state-changing request is sent at all. Otherwise, for every plan
        and every ordered session pair, the owner creates a resource, the
        other session attempts each planned state transition on it, the
        owner verifies the effect, and the owner deletes the resource.
        Mutations touch only resources this scan created, and a cycle
        whose create step cannot be verified as owned — or whose created
        id cannot be tracked — is abandoned before any transition, so no
        untracked resource is ever mutated or left behind.
        """
        if not self.config.mutation_enabled and not self.config.mutation_dry_run:
            return finding_number
        plans = plan_workflows(endpoints, self.config)
        result.workflow_candidates = len(plans)
        result.workflow_plans = plans
        if self.config.mutation_dry_run:
            result.warnings.append(
                f"mutation dry-run: {len(plans)} workflow plan(s) built, "
                "no state-changing requests sent"
            )
            return finding_number
        lookup = {(ep.method.upper(), ep.path): ep for ep in endpoints}
        registry = CreatedResourceRegistry()
        for plan in plans:
            for owner in sessions:
                for actor in sessions:
                    if actor.name == owner.name:
                        continue
                    finding_number, aborted = self._workflow_cycle(
                        plan, owner, actor, lookup, registry, client, store, result, finding_number
                    )
                    if aborted:
                        return finding_number
        return finding_number

    def _workflow_cycle(
        self,
        plan: WorkflowPlan,
        owner: SessionSpec,
        actor: SessionSpec,
        lookup: dict[tuple[str, str], Endpoint],
        registry: CreatedResourceRegistry,
        client: HttpClient,
        store: EvidenceStore,
        result: ScanResult,
        finding_number: int,
    ) -> tuple[int, bool]:
        """One create → verify → transition → cleanup cycle.

        Returns ``(finding_number, aborted)``; ``aborted`` is True only
        when the request budget ran out mid-cycle, in which case the
        cycle's pending findings are discarded unrecorded and the caller
        stops the pass. Cleanup is best-effort even on abort, and any
        resource that cannot be verified deleted is reported as leftover
        so the researcher can remove it by hand.
        """
        created: CreatedResource | None = None
        pending: list[tuple[Finding, Any, Any, Any, Any, list[MutationRecord], dict[str, Any]]] = []
        cleanup_status = "not_attempted"
        try:
            create_ep = lookup.get(("POST", plan.create_endpoint))
            read_ep = lookup.get(("GET", plan.read_endpoint))
            cleanup_ep = lookup.get(("DELETE", plan.cleanup_endpoint))
            if create_ep is None or read_ep is None or cleanup_ep is None:
                result.warnings.append(
                    f"workflow plan for '{plan.resource_kind}' skipped: spec endpoints changed after planning"
                )
                return finding_number, False
            if not is_mutation_endpoint_allowed(create_ep, self.config):
                return finding_number, False

            # --- create (owner) ---
            create_request = _request_for(owner, create_ep, None, json_body=plan.create_payload)
            create_response = client.request(
                create_request.method, create_request.url, create_request.headers,
                json_body=create_request.json_body,
            )
            create_status = create_response.status
            if create_status < 200 or create_status >= 300:
                if create_response.error:
                    result.warnings.append(
                        f"workflow create for '{plan.resource_kind}' failed without a response; "
                        "a resource may have been created without a trackable id"
                    )
                return finding_number, False
            resource_id: str | None = None
            if isinstance(create_response.json_body, dict):
                raw_id = create_response.json_body.get(plan.id_field)
                if raw_id is not None and not isinstance(raw_id, (dict, list)):
                    resource_id = str(raw_id)
            if resource_id is None:
                result.warnings.append(
                    f"workflow create for '{plan.resource_kind}' succeeded but the response "
                    f"carries no '{plan.id_field}'; skipping transitions so no untracked "
                    "resource is mutated"
                )
                return finding_number, False
            created = CreatedResource(
                kind=plan.resource_kind, value=resource_id,
                owner_session=owner.name, cleanup_endpoint=plan.cleanup_endpoint,
            )
            registry.register(created)
            resource_ref = ResourceRef(
                kind=plan.resource_kind, value=resource_id, owner_session=owner.name
            )

            # --- verify (owner): the resource must be the owner's ---
            verify_request = _request_for(owner, read_ep, resource_ref)
            verify_response = client.request(
                verify_request.method, verify_request.url, verify_request.headers
            )
            if not 200 <= verify_response.status < 300:
                result.warnings.append(
                    f"workflow verify for '{plan.resource_kind}={resource_id}' failed "
                    f"(HTTP {verify_response.status}); abandoning the cycle before any transition"
                )
            else:
                ownership = analyze_ownership(
                    verify_response.json_body, self.config.identity_fields, [owner]
                )
                if ownership.matches_session != owner.name:
                    result.warnings.append(
                        f"workflow verify for '{plan.resource_kind}={resource_id}' could not "
                        "establish the owner; abandoning the cycle before any transition"
                    )
                else:
                    finding_number, resource_gone = self._workflow_transitions(
                        plan, owner, actor, lookup, registry, created, resource_ref,
                        create_status, client, result, finding_number, pending,
                    )
                    if resource_gone:
                        # The actor's DELETE removed the resource; the
                        # post-transition read already verified it gone.
                        cleanup_status = "already_gone"
                        registry.remove(created)
                        created = None
            # --- cleanup (owner) ---
            if created is not None:
                cleanup_status = self._workflow_cleanup(
                    plan, owner, created, resource_ref, lookup, registry, client, result
                )
            # --- finalize pending findings with the cleanup outcome ---
            for finding, orig_req, test_req, orig_resp, test_resp, mutations, extra in pending:
                finding.workflow.cleanup_status = cleanup_status
                extra["cleanup_status"] = cleanup_status
                finding.evidence_dir = str(Path(self.config.output_dir) / finding.finding_id)
                evidence_dir = store.write(
                    finding, orig_req, test_req, orig_resp, test_resp, mutations, extra
                )
                finding.evidence_dir = str(evidence_dir)
                result.findings.append(finding)
            return finding_number, False
        except BudgetExceeded as exc:
            result.warnings.append(str(exc))
            if created is not None and registry.contains(created):
                self._workflow_cleanup(
                    plan, owner, created,
                    ResourceRef(kind=plan.resource_kind, value=created.value, owner_session=owner.name),
                    lookup, registry, client, result,
                )
            return finding_number, True

    def _workflow_transitions(
        self,
        plan: WorkflowPlan,
        owner: SessionSpec,
        actor: SessionSpec,
        lookup: dict[tuple[str, str], Endpoint],
        registry: CreatedResourceRegistry,
        created: CreatedResource,
        resource_ref: ResourceRef,
        create_status: int,
        client: HttpClient,
        result: ScanResult,
        finding_number: int,
        pending: list[tuple[Finding, Any, Any, Any, Any, list[MutationRecord], dict[str, Any]]],
    ) -> tuple[int, bool]:
        """Attempt each planned transition on the owner's created resource.

        Each transition is judged on the owner's verification read
        afterwards, never on the actor's response alone. Findings are
        pended — not written — until cleanup completes, so their
        evidence carries the final cleanup outcome. Returns
        ``(finding_number, resource_gone)``; ``resource_gone`` is True
        when an actor DELETE removed the resource, so the cycle skips
        its cleanup step.
        """
        read_ep = lookup[("GET", plan.read_endpoint)]
        for transition in plan.transitions:
            trans_ep = lookup.get((transition.method.upper(), transition.endpoint))
            if trans_ep is None:
                continue
            # The owner's pre-transition read is both the evidence
            # baseline and the source of the field's current value.
            pre_request = _request_for(owner, read_ep, resource_ref)
            pre_response = client.request(pre_request.method, pre_request.url, pre_request.headers)
            if not 200 <= pre_response.status < 300:
                result.warnings.append(
                    f"workflow pre-transition read for '{plan.resource_kind}={resource_ref.value}' "
                    f"failed (HTTP {pre_response.status}); stopping transitions for this cycle"
                )
                return finding_number, False
            pre_body = pre_response.json_body if isinstance(pre_response.json_body, dict) else {}
            if transition.method.upper() == "DELETE":
                # An actor DELETE is gated exactly like a cleanup DELETE:
                # the target must be a resource this scan created.
                if not is_cleanup_allowed(trans_ep, self.config, registry, created):
                    continue
                body: Any = None
                new_value: Any = "deleted"
                pre_value: Any = "exists"
                label = "DELETE"
            else:
                if not is_mutation_endpoint_allowed(trans_ep, self.config):
                    continue
                if transition.field is None:
                    continue
                pre_value = pre_body.get(transition.field)
                new_value = transition_value(transition.field_schema, pre_value)
                if new_value is None:
                    result.warnings.append(
                        f"workflow transition {transition.method} {transition.endpoint} skipped: "
                        "no safe replacement value for its field"
                    )
                    continue
                body = {transition.field: new_value}
                label = f"{transition.method} {transition.field}"
            actor_request = _request_for(actor, trans_ep, resource_ref, json_body=body)
            responses = []
            for _ in range(self.config.repeats):
                responses.append(
                    client.request(
                        actor_request.method, actor_request.url, actor_request.headers,
                        json_body=actor_request.json_body,
                    )
                )
            first = responses[0]
            statuses = [response.status for response in responses]
            # A 404 on a DELETE repeat means the resource is already gone:
            # the deletion held, it did not fail. Only repeats are mapped —
            # a 404 on the first attempt cannot be attributed to the actor.
            effective = statuses
            if transition.method.upper() == "DELETE" and len(statuses) > 1:
                effective = [statuses[0]] + [200 if s == 404 else s for s in statuses[1:]]
            post_request = _request_for(owner, read_ep, resource_ref)
            post_response = client.request(post_request.method, post_request.url, post_request.headers)
            if transition.method.upper() == "DELETE":
                state_changed = post_response.status == 404
                post_value: Any = None if state_changed else pre_value
            else:
                post_body = post_response.json_body if isinstance(post_response.json_body, dict) else {}
                post_value = post_body.get(transition.field) if 200 <= post_response.status < 300 else None
                state_changed = post_value != pre_value
            state, reason = verify_workflow_mutation(
                create_status, effective, state_changed, label
            )
            if state.value == "FALSE_POSITIVE":
                if transition.method.upper() == "DELETE" and state_changed:
                    # The resource is gone but the actor's first attempt
                    # 404'd, so the deletion cannot be attributed to the
                    # actor: no finding, but no cleanup is needed either.
                    return finding_number, True
                continue
            finding_number += 1
            finding = Finding(
                finding_id=f"FINDING-{finding_number:04d}", type=FindingType.WORKFLOW_MUTATION,
                state=state, endpoint=transition.endpoint, method=transition.method,
                resource_kind=plan.resource_kind, resource_value=resource_ref.value,
                owner_session=owner.name, test_session=actor.name,
                expected="Only the owning session may change the resource's state",
                observed=f"Session {actor.name} received HTTP {first.status}",
                reproduction_success=sum(200 <= s < 300 for s in effective),
                reproduction_total=len(effective),
                workflow=WorkflowEvidenceModel(
                    resource_kind=plan.resource_kind, resource_id=resource_ref.value,
                    transition=label, state_changed=state_changed,
                    cleanup_status="pending",
                    notes=[f"planned workflow: {plan.describe()}"],
                ),
                reason=reason,
            )
            mutations = [
                auth_context_mutation(owner, actor),
                MutationRecord(
                    kind="state-transition", location="json" if transition.field else "resource",
                    field=transition.field or "(resource)",
                    before=None if pre_value is None else str(pre_value),
                    after=None if new_value is None else str(new_value),
                    note=f"actor attempted {label} on the owner's resource",
                ),
            ]
            extra = {
                "workflow_plan": plan.describe(),
                "plan_notes": plan.notes,
                "transition_field": transition.field,
                "state_before": pre_value,
                "state_after": post_value,
            }
            pending.append((finding, pre_request, actor_request, pre_response, first, mutations, extra))
            if transition.method.upper() == "DELETE" and state_changed:
                # The resource is gone; no further transition can run on it.
                return finding_number, True
        return finding_number, False


    def _property_tests(self, endpoints, sessions, client, store, result, finding_number):
        """V8 BOPLA/mass-assignment on self-created resources only.

        Shares the V4 mutation opt-in: without --enable-mutation no
        state-changing request is sent. One representative (preferably
        unprivileged) owner per candidate; confirmation is the owner's
        verification read showing the protected property applied, and
        every created resource is deleted and verified gone.
        """
        if not self.config.mutation_enabled and not self.config.mutation_dry_run:
            return finding_number
        candidates = plan_property_tests(endpoints, self.config)
        result.property_candidates = len(candidates)
        if self.config.mutation_dry_run:
            if candidates:
                result.warnings.append(
                    f"mutation dry-run: {len(candidates)} property-level candidate(s) "
                    "planned, no state-changing requests sent"
                )
            return finding_number
        lookup = {(ep.method.upper(), ep.path): ep for ep in endpoints}
        registry = CreatedResourceRegistry()
        owner = next(
            (s for s in sessions if (s.identity.role or "").lower()
             not in {r.lower() for r in self.config.privileged_roles}),
            sessions[0],
        )
        exposure_seen: set[tuple[str, str]] = set()

        def create(plan, payload):
            ep = lookup[("POST", plan.create_endpoint)]
            req = _request_for(owner, ep, None, json_body=payload)
            resp = client.request(req.method, req.url, req.headers, json_body=payload)
            rid = None
            if 200 <= resp.status < 300 and isinstance(resp.json_body, dict):
                raw = resp.json_body.get(plan.id_field)
                if raw is not None and not isinstance(raw, (dict, list)):
                    rid = str(raw)
            created = None
            if rid is not None:
                created = CreatedResource(kind=plan.resource_kind, value=rid,
                                          owner_session=owner.name,
                                          cleanup_endpoint=plan.cleanup_endpoint)
                registry.register(created)
            return req, resp, created

        def read(plan, created):
            ep = lookup[("GET", plan.read_endpoint)]
            ref = ResourceRef(kind=plan.resource_kind, value=created.value,
                              owner_session=owner.name)
            req = _request_for(owner, ep, ref)
            return req, client.request(req.method, req.url, req.headers)

        def cleanup(plan, created):
            if created is None:
                return "not_attempted"
            ref = ResourceRef(kind=plan.resource_kind, value=created.value,
                              owner_session=owner.name)
            return self._workflow_cleanup(plan, owner, created, ref, lookup,
                                          registry, client, result)

        try:
            for cand in candidates:
                plan = cand.plan
                # Baseline: normal create, owner verify, cleanup.
                base_req, base_resp, base_created = create(plan, dict(plan.create_payload))
                if base_created is None:
                    if 200 <= base_resp.status < 300:
                        result.warnings.append(
                            f"property baseline for '{plan.resource_kind}' created an "
                            "untrackable resource; candidate skipped"
                        )
                    continue
                try:
                    _, base_read = read(plan, base_created)
                finally:
                    base_cleanup = cleanup(plan, base_created)
                if not 200 <= base_read.status < 300 or not isinstance(base_read.json_body, dict):
                    continue
                ownership = analyze_ownership(base_read.json_body,
                                              self.config.identity_fields, [owner])
                if ownership.matches_session != owner.name:
                    result.warnings.append(
                        f"property baseline for '{plan.resource_kind}' could not establish "
                        "the owner; candidate skipped"
                    )
                    continue
                baseline_value = base_read.json_body.get(cand.field)
                # Excessive-exposure evidence (credential-like fields).
                for field_name, value in sorted(base_read.json_body.items()):
                    key = (plan.create_endpoint, field_name.lower())
                    if (field_name.lower() in CREDENTIAL_FIELDS and value not in (None, "", [])
                            and key not in exposure_seen):
                        exposure_seen.add(key)
                        in_create = isinstance(base_resp.json_body, dict) and bool(
                            base_resp.json_body.get(field_name))
                        state, reason = verify_property_exposure(
                            field=field_name, present=True, reproducible=in_create)
                        if state.value != "FALSE_POSITIVE":
                            finding_number += 1
                            finding = Finding(
                                finding_id=f"FINDING-{finding_number:04d}",
                                type=FindingType.BOPLA, state=state,
                                endpoint=plan.read_endpoint, method="GET",
                                resource_kind=plan.resource_kind,
                                resource_value=base_created.value,
                                owner_session=owner.name, test_session=owner.name,
                                expected="Credential-like properties are not returned",
                                observed=f"representation carries '{field_name}'",
                                sensitive_fields=[field_name],
                                reproduction_success=2 if in_create else 1,
                                reproduction_total=2, ownership=ownership,
                                property=PropertyEvidenceModel(
                                    field=field_name, category="credential",
                                    mode="exposure", applied=True,
                                    cleanup_status=base_cleanup,
                                    basis=["credential-like property in representation"]),
                                reason=reason)
                            finding.evidence_dir = str(Path(self.config.output_dir) / finding.finding_id)
                            finding.evidence_dir = str(store.write(
                                finding, base_req, base_req, base_resp, base_read, [],
                                {"property_field": field_name, "mode": "exposure"}))
                            result.findings.append(finding)
                value = submitted_value(cand, owner, sessions, self.config, baseline_value)
                if value is None:
                    continue
                statuses: list[int] = []
                applied_flags: list[bool] = []
                cleanups: list[str] = []
                test_req = test_resp = None
                if cand.mode == "create":
                    for _ in range(self.config.repeats):
                        payload = {**plan.create_payload, cand.field: value}
                        req, resp, created = create(plan, payload)
                        statuses.append(resp.status)
                        if test_req is None:
                            test_req, test_resp = req, resp
                        if created is None:
                            applied_flags.append(False)
                            continue
                        try:
                            _, verify = read(plan, created)
                            applied_flags.append(
                                200 <= verify.status < 300
                                and isinstance(verify.json_body, dict)
                                and verify.json_body.get(cand.field) == value)
                        finally:
                            cleanups.append(cleanup(plan, created))
                else:  # update (PATCH own resource)
                    req, resp, created = create(plan, dict(plan.create_payload))
                    if created is None:
                        continue
                    try:
                        ep = lookup[("PATCH", cand.endpoint)]
                        ref = ResourceRef(kind=plan.resource_kind, value=created.value,
                                          owner_session=owner.name)
                        for _ in range(self.config.repeats):
                            test_req = _request_for(owner, ep, ref,
                                                    json_body={cand.field: value})
                            test_resp = client.request(
                                test_req.method, test_req.url, test_req.headers,
                                json_body={cand.field: value})
                            statuses.append(test_resp.status)
                            _, verify = read(plan, created)
                            applied_flags.append(
                                200 <= verify.status < 300
                                and isinstance(verify.json_body, dict)
                                and verify.json_body.get(cand.field) == value)
                    finally:
                        cleanups.append(cleanup(plan, created))
                applied = any(applied_flags)
                state, reason = verify_bopla(
                    create_or_baseline_status=base_resp.status, test_statuses=statuses,
                    applied=applied, basis=cand.basis, field=cand.field)
                if state.value == "FALSE_POSITIVE" or test_req is None or test_resp is None:
                    continue
                if applied and not all(applied_flags) and state.value == "CONFIRMED":
                    state = state.LIKELY
                cleanup_status = ("deleted" if cleanups and all(
                    c in {"deleted", "already_gone"} for c in cleanups) else "failed")
                finding_number += 1
                finding = Finding(
                    finding_id=f"FINDING-{finding_number:04d}", type=FindingType.BOPLA,
                    state=state, endpoint=cand.endpoint, method=cand.method,
                    resource_kind=plan.resource_kind,
                    resource_value=base_created.value,
                    owner_session=owner.name, test_session=owner.name,
                    expected=f"Property '{cand.field}' is server-controlled",
                    observed=f"owner session set '{cand.field}' via {cand.mode}",
                    sensitive_fields=[cand.field],
                    reproduction_success=sum(applied_flags),
                    reproduction_total=len(applied_flags), ownership=ownership,
                    property=PropertyEvidenceModel(
                        field=cand.field, category=cand.category, mode=cand.mode,
                        basis=cand.basis, submitted_value=str(value),
                        baseline_value=None if baseline_value is None else str(baseline_value),
                        observed_value=str(value) if applied else None,
                        applied=applied, cleanup_status=cleanup_status,
                        notes=[f"planned workflow: {plan.describe()}"]),
                    reason=reason)
                mutations = [MutationRecord(
                    kind="property-assignment", location="json", field=cand.field,
                    before=None if baseline_value is None else str(baseline_value),
                    after=str(value), note=f"client supplied protected property via {cand.mode}")]
                finding.evidence_dir = str(Path(self.config.output_dir) / finding.finding_id)
                finding.evidence_dir = str(store.write(
                    finding, base_req, test_req, base_resp, test_resp, mutations,
                    {"property_field": cand.field, "mode": cand.mode,
                     "basis": cand.basis, "cleanup_status": cleanup_status}))
                result.findings.append(finding)
        except BudgetExceeded as exc:
            result.warnings.append(str(exc))
        return finding_number


    def _token_tests(self, endpoints, sessions, client, store, result, finding_number):
        """V9 token/session confusion with supplied sessions only.

        Read-only identity probes (GET, no path parameters). APEX never
        forges or modifies a token: experiments replay the researcher's
        own credentials — expired/mismatched as supplied, mixed across
        their own sessions, or omitted as a control — and judge which
        identity the response resolves to.
        """
        if not self.config.token_checks_enabled:
            return finding_number
        inventories = [inventory_session(s) for s in sessions]
        report = TokenReport(inventories=inventories, notes=[
            "supplied sessions only; no token was forged, modified, or signed",
            "JWT claims are unverified evidence; acceptance is judged live",
        ])
        result.token_report = report
        probes = [ep for ep in endpoints
                  if ep.method.upper() == "GET" and not ep.path_parameters()
                  and is_allowed(ep, self.config)][:5]
        inv_by_name = {i.session: i for i in inventories}
        seen: set[tuple[str, str, str, str]] = set()

        def resolved(resp):
            if not 200 <= resp.status < 300:
                return None, None
            ownership = analyze_ownership(resp.json_body, self.config.identity_fields, sessions)
            return ownership.matches_session, ownership

        def emit(experiment, ep, actor_name, owner_name, orig_req, orig_resp,
                 test_req, test_resp, statuses, ownership):
            nonlocal finding_number
            key = (experiment, ep.path, actor_name, owner_name)
            if key in seen:
                return
            seen.add(key)
            reproducible = len(statuses) > 1 and all(200 <= s < 300 for s in statuses)
            state, reason = verify_token_confusion(
                experiment=experiment, accepted=True, reproducible=reproducible,
                declared_expectation=True)
            if state.value == "FALSE_POSITIVE":
                return
            inv = inv_by_name.get(actor_name) or inv_by_name.get(owner_name)
            finding_number += 1
            finding = Finding(
                finding_id=f"FINDING-{finding_number:04d}",
                type=FindingType.TOKEN_CONFUSION, state=state,
                endpoint=ep.path, method="GET", resource_kind="session",
                resource_value=owner_name, owner_session=owner_name,
                test_session=actor_name,
                expected="Only a valid, expected credential resolves to the identity",
                observed=f"{experiment} resolved to session '{owner_name}'",
                reproduction_success=sum(200 <= s < 300 for s in statuses),
                reproduction_total=len(statuses), ownership=ownership,
                token=TokenEvidenceModel(
                    experiment=experiment,
                    mechanisms=inv.mechanisms if inv else [],
                    fingerprint=inv.fingerprint if inv else "",
                    issuer=inv.issuer if inv else None,
                    audience=inv.audience if inv else None,
                    expires_at=inv.expires_at if inv else None,
                    resolved_session=owner_name,
                    notes=["credential values are never recorded; fingerprint only"]),
                reason=reason)
            finding.evidence_dir = str(Path(self.config.output_dir) / finding.finding_id)
            finding.evidence_dir = str(store.write(
                finding, orig_req, test_req, orig_resp, test_resp,
                [MutationRecord(kind="auth-context", location="session",
                                field="authentication", before=actor_name,
                                after=owner_name, note=experiment)],
                {"experiment": experiment}))
            result.findings.append(finding)

        try:
            for ep in probes:
                baselines = {}
                for session in sessions:
                    req = _request_for(session, ep)
                    resp = client.request(req.method, req.url, req.headers)
                    name, ownership = resolved(resp)
                    baselines[session.name] = (req, resp, name, ownership)
                usable = [n for n, (_, _, name, _) in baselines.items() if name == n]
                if not usable:
                    continue
                # Unauthenticated control.
                anon_req = PreparedRequest(method="GET",
                    url=sessions[0].base_url.rstrip("/") + ep.path, headers={})
                anon_resp = client.request("GET", anon_req.url, {})
                anon_name, anon_own = resolved(anon_resp)
                report.experiments.append(TokenExperiment(
                    name="unauthenticated-identity", endpoint=ep.path,
                    session="unauthenticated",
                    outcome="confusion" if anon_name else "held",
                    resolved_session=anon_name))
                if anon_name and anon_own is not None:
                    req, resp, _, _ = baselines[anon_name]
                    emit("unauthenticated-identity", ep, "unauthenticated", anon_name,
                         req, resp, anon_req, anon_resp,
                         [anon_resp.status] * self.config.repeats, anon_own)
                for session in sessions:
                    inv = inv_by_name[session.name]
                    req, resp, name, ownership = baselines[session.name]
                    checks: list[str] = []
                    if inv.expired:
                        checks.append("expired-token")
                    if (session.identity.expected_issuer and inv.issuer
                            and inv.issuer != session.identity.expected_issuer):
                        checks.append("issuer-mismatch")
                    if (session.identity.expected_audience and inv.audience
                            and session.identity.expected_audience not in inv.audience.split(",")):
                        checks.append("audience-mismatch")
                    if inv.subject_matches_identity is False and name not in (None, session.name):
                        checks.append("subject-mismatch")
                    for check in checks:
                        accepted = name is not None
                        report.experiments.append(TokenExperiment(
                            name=check, endpoint=ep.path, session=session.name,
                            outcome="confusion" if accepted else "held",
                            resolved_session=name))
                        if accepted and ownership is not None:
                            emit(check, ep, session.name, name, req, resp, req, resp,
                                 [resp.status] * self.config.repeats, ownership)
                # Mixed own credentials: actor header + owner cookie.
                for actor in sessions:
                    for owner in sessions:
                        if actor.name == owner.name or not owner.cookies or not actor.headers:
                            continue
                        headers = {k: v for k, v in actor.headers.items()
                                   if k.lower() != "cookie"}
                        headers["Cookie"] = "; ".join(
                            f"{k}={v}" for k, v in owner.cookies.items())
                        mixed_req = PreparedRequest(
                            method="GET",
                            url=actor.base_url.rstrip("/") + ep.path, headers=headers)
                        mixed_resp = client.request("GET", mixed_req.url, headers)
                        name, ownership = resolved(mixed_resp)
                        confusion = name == owner.name
                        report.experiments.append(TokenExperiment(
                            name="mixed-credentials", endpoint=ep.path,
                            session=actor.name,
                            outcome="confusion" if confusion else "held",
                            resolved_session=name,
                            notes=[f"header session={actor.name} cookie session={owner.name}"]))
                        if confusion and ownership is not None:
                            req, resp, _, _ = baselines[owner.name]
                            emit("mixed-credentials", ep, actor.name, owner.name,
                                 req, resp, mixed_req, mixed_resp,
                                 [mixed_resp.status], ownership)
        except BudgetExceeded as exc:
            result.warnings.append(str(exc))
        return finding_number

    def _protocol_tests(
        self,
        sessions: list[SessionSpec],
        client: HttpClient,
        store: EvidenceStore,
        result: ScanResult,
        finding_number: int,
    ) -> int:
        """Run V7 additional-protocol discovery and GraphQL experiments.

        GraphQL: the schema is inventoried from live introspection (or
        a researcher-supplied introspection file), and each testable
        object-access query field is replayed across sessions with the
        owner's known resources — the V1 BOLA experiment over a
        different transport, judged on the returned ``data`` payload
        and ownership evidence, never on the HTTP status alone.
        Mutations and subscriptions are inventoried and never sent.

        gRPC: a researcher-supplied reflection/descriptor artifact is
        inventoried into the same operation model. APEX bundles no
        gRPC transport, so methods are discovery only — the report
        says so per operation instead of claiming coverage it lacks.

        Protocol findings reuse the BOLA type, so the V5 invariant and
        V6 chain passes judge them alongside REST findings; the
        protocol evidence on each finding names the surface.
        """
        config = self.config
        if not (config.graphql_path or config.graphql_introspection_file or config.grpc_descriptor_file):
            return finding_number
        inventories: list[ProtocolInventory] = []
        notes: list[str] = []
        experiments = 0

        if config.grpc_descriptor_file:
            payload = load_descriptor_file(config.grpc_descriptor_file)
            inventories.append(
                parse_descriptor(payload, source=f"descriptor file {config.grpc_descriptor_file}")
            )

        if config.graphql_path or config.graphql_introspection_file:
            graphql_path = config.graphql_path or "/graphql"
            if not graphql_path.startswith("/") or "://" in graphql_path:
                raise ValueError(
                    "graphql_path must be a path on the target host (e.g. /graphql), "
                    "not a URL"
                )
            surface = None
            if config.graphql_introspection_file:
                payload = load_introspection_file(config.graphql_introspection_file)
                surface = parse_introspection(
                    payload,
                    source=f"introspection file {config.graphql_introspection_file}",
                    endpoint=graphql_path,
                )
            else:
                introspection_request = _graphql_request(
                    sessions[0], graphql_path, INTROSPECTION_QUERY, {}, "ApexIntrospection"
                )
                try:
                    response = client.request(
                        introspection_request.method,
                        introspection_request.url,
                        introspection_request.headers,
                        json_body=introspection_request.json_body,
                    )
                except BudgetExceeded as exc:
                    result.warnings.append(str(exc))
                    result.protocol_report = ProtocolReport(inventories=inventories, notes=notes)
                    return finding_number
                try:
                    surface = parse_introspection(
                        response.json_body, source="live introspection", endpoint=graphql_path
                    )
                except ValueError as exc:
                    # Introspection disabled is a common, legitimate
                    # configuration. It is reported as an unexamined
                    # surface — never as an empty, safe one — and the
                    # rest of the scan stands.
                    result.warnings.append(
                        f"GraphQL introspection at {graphql_path} yielded no schema "
                        f"({exc}); the GraphQL surface was not examined. Supply "
                        "--graphql-introspection-file to inventory it offline."
                    )
                    inventories.append(
                        ProtocolInventory(
                            protocol="graphql",
                            source="live introspection",
                            endpoint=graphql_path,
                            notes=["introspection yielded no schema; surface not examined"],
                        )
                    )
            if surface is not None:
                inventories.append(surface.inventory)
                finding_number, experiments, aborted = self._graphql_experiments(
                    surface, graphql_path, sessions, client, store, result, finding_number
                )
                if aborted:
                    result.protocol_candidates = experiments
                    result.protocol_report = ProtocolReport(
                        inventories=inventories, experiments=experiments, notes=notes
                    )
                    return finding_number

        result.protocol_candidates = experiments
        result.protocol_report = ProtocolReport(
            inventories=inventories, experiments=experiments, notes=notes
        )
        return finding_number

    def _graphql_experiments(
        self,
        surface: Any,
        graphql_path: str,
        sessions: list[SessionSpec],
        client: HttpClient,
        store: EvidenceStore,
        result: ScanResult,
        finding_number: int,
    ) -> tuple[int, int, bool]:
        """Replay each testable GraphQL query field across sessions.

        Returns ``(finding_number, experiments, aborted)``; ``aborted``
        is True only when the request budget ran out. Every ordered
        owner/actor pair with a matching known resource is one
        experiment, mirroring the tenant pass's both-directions rule.
        """
        experiments = 0
        dynamic = set(self.config.dynamic_fields + self.config.ignored_fields)
        for operation in surface.inventory.testable_operations:
            if not is_graphql_operation_allowed(operation.kind, self.config):
                continue
            selection = surface.selection_for(operation)
            operation_name, query = build_query(operation, selection)
            for owner in sessions:
                resources = [
                    ref
                    for ref in known_resources(owner.known_resources, owner.name)
                    if ref.kind.lower() in operation.resource_kinds
                ]
                for resource in resources:
                    variables = {
                        operation.resource_argument: variable_value(operation, resource.value)
                    }
                    owner_request = _graphql_request(
                        owner, graphql_path, query, variables, operation_name
                    )
                    try:
                        owner_response = client.request(
                            owner_request.method,
                            owner_request.url,
                            owner_request.headers,
                            json_body=owner_request.json_body,
                        )
                    except BudgetExceeded as exc:
                        result.warnings.append(str(exc))
                        return finding_number, experiments, True
                    owner_accessed = field_accessed(
                        owner_response.status, owner_response.json_body, operation.name
                    )
                    # Ownership is checked only against the resource's
                    # owner session, exactly as in the REST BOLA pass.
                    ownership = analyze_ownership(
                        field_payload(owner_response.json_body, operation.name),
                        self.config.identity_fields,
                        [owner],
                    )
                    for actor in sessions:
                        if actor.name == owner.name:
                            continue
                        actor_request = _graphql_request(
                            actor, graphql_path, query, variables, operation_name
                        )
                        responses = []
                        try:
                            for _ in range(self.config.repeats):
                                responses.append(
                                    client.request(
                                        actor_request.method,
                                        actor_request.url,
                                        actor_request.headers,
                                        json_body=actor_request.json_body,
                                    )
                                )
                        except BudgetExceeded as exc:
                            result.warnings.append(str(exc))
                            return finding_number, experiments, True
                        experiments += 1
                        first = responses[0]
                        actor_accessed = [
                            field_accessed(r.status, r.json_body, operation.name)
                            for r in responses
                        ]
                        diff = compare_responses(
                            owner_response, first, dynamic, self.config.sensitive_fields
                        )
                        state, reason = verify_graphql_access(
                            owner_accessed, actor_accessed, ownership, diff
                        )
                        if state.value == "FALSE_POSITIVE":
                            continue
                        finding_number += 1
                        finding = Finding(
                            finding_id=f"FINDING-{finding_number:04d}",
                            type=FindingType.BOLA,
                            state=state,
                            endpoint=f"{graphql_path}#{operation.name}",
                            method="POST",
                            resource_kind=resource.kind,
                            resource_value=resource.value,
                            owner_session=owner.name,
                            test_session=actor.name,
                            observed=(
                                f"Session {actor.name} received GraphQL data for "
                                f"'{operation.name}' (HTTP {first.status})"
                            ),
                            sensitive_fields=diff.shared_sensitive,
                            reproduction_success=sum(actor_accessed),
                            reproduction_total=len(responses),
                            ownership=ownership,
                            protocol=ProtocolEvidenceModel(
                                protocol="graphql",
                                operation=operation.name,
                                operation_kind=operation.kind,
                                notes=[
                                    "read-only query operation over HTTP POST transport",
                                    f"resource argument '{operation.resource_argument}' "
                                    f"addressed known {resource.kind}={resource.value}",
                                ],
                            ),
                            reason=reason,
                        )
                        mutations = [auth_context_mutation(owner, actor)]
                        finding.evidence_dir = str(
                            Path(self.config.output_dir) / finding.finding_id
                        )
                        evidence_dir = store.write(
                            finding,
                            owner_request,
                            actor_request,
                            owner_response,
                            first,
                            mutations,
                            {
                                "comparison_notes": diff.notes,
                                "protocol": "graphql",
                                "operation": operation.name,
                                "operation_kind": operation.kind,
                                "selection": selection,
                            },
                        )
                        finding.evidence_dir = str(evidence_dir)
                        result.findings.append(finding)
        return finding_number, experiments, False

    def _workflow_cleanup(
        self,
        plan: WorkflowPlan,
        owner: SessionSpec,
        created: CreatedResource,
        resource_ref: ResourceRef,
        lookup: dict[tuple[str, str], Endpoint],
        registry: CreatedResourceRegistry,
        client: HttpClient,
        result: ScanResult,
    ) -> str:
        """Delete the owner's created resource and verify it is gone.

        Returns the cleanup status for the finding evidence. A failed
        cleanup is recorded as a leftover so the researcher can remove
        the resource by hand — it is never silently dropped.
        """
        cleanup_ep = lookup.get(("DELETE", plan.cleanup_endpoint))
        if cleanup_ep is None or not is_cleanup_allowed(cleanup_ep, self.config, registry, created):
            result.warnings.append(
                f"workflow cleanup refused for '{plan.resource_kind}={created.value}'; "
                "resource may remain on the target"
            )
            result.leftover_resources.append(created)
            return "failed"
        cleanup_request = _request_for(owner, cleanup_ep, resource_ref)
        try:
            client.request(cleanup_request.method, cleanup_request.url, cleanup_request.headers)
        except BudgetExceeded as exc:
            result.warnings.append(str(exc))
            result.leftover_resources.append(created)
            return "failed"
        read_ep = lookup.get(("GET", plan.read_endpoint))
        if read_ep is not None:
            verify_request = _request_for(owner, read_ep, resource_ref)
            verify_response = client.request(
                verify_request.method, verify_request.url, verify_request.headers
            )
            if verify_response.status == 404:
                registry.remove(created)
                return "deleted"
        result.warnings.append(
            f"workflow cleanup for '{plan.resource_kind}={created.value}' could not be "
            "verified (resource still readable); it may remain on the target"
        )
        result.leftover_resources.append(created)
        return "failed"
