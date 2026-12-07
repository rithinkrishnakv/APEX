"""End-to-end deterministic BOLA scan orchestration."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from apex.config.settings import ScanConfig
from apex.diff.compare import compare_responses
from apex.discovery.functions import discover_functions
from apex.discovery.resources import extract_resources, known_resources
from apex.discovery.surface import discover_surface
from apex.evidence.store import EvidenceStore
from apex.http.client import BudgetExceeded, HttpClient
from apex.models.core import Endpoint, FunctionCandidate, PreparedRequest, ResourceRef, SessionSpec
from apex.models.findings import Finding, FindingType, TenantEvidenceModel
from apex.mutation.engine import auth_context_mutation, fill_path
from apex.openapi.parser import parse_openapi
from apex.properties.ownership import analyze_ownership
from apex.properties.roles import RoleExpectation, build_role_matrix, find_role_values
from apex.properties.tenants import analyze_tenant_evidence, tenant_of
from apex.safety.governor import is_allowed
from apex.storage.database import ScanDatabase
from apex.verification.bfla import verify_bfla, verify_role_boundary
from apex.verification.bola import verify_bola
from apex.verification.tenant import verify_tenant_isolation


@dataclass
class ScanResult:
    endpoints: list[Endpoint] = field(default_factory=list)
    candidates: int = 0
    function_candidates: int = 0
    tenant_candidates: int = 0
    resources: list[ResourceRef] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    requests_made: int = 0
    warnings: list[str] = field(default_factory=list)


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
    session: SessionSpec, endpoint: Endpoint, resource: ResourceRef | None = None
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
        host_a, host_b = urlparse(session_a.base_url).hostname, urlparse(session_b.base_url).hostname
        if host_a != host_b:
            raise ValueError("cross-session testing requires sessions for the same target host")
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
        finally:
            result.requests_made = client.requests_made
            client.close()

        database = ScanDatabase(self.config.database_path)
        try:
            scan_id = database.record_scan(session_a.base_url, len(endpoints), result.requests_made)
            database.record_resources(scan_id, result.resources)
            database.record_findings(scan_id, result.findings)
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
