"""Cross-finding attack-chain composition.

The composer is pure analysis, like the invariant evaluator before
it: it takes the findings the BOLA, BFLA, role-boundary,
tenant-isolation, and workflow passes already produced and links them
into chains wherever a declarative pattern's evidence conditions hold.
It sends no requests, reclassifies nothing, and creates no new
findings — a chain is a second-layer record over findings that already
stand on their own evidence.

Linking rules, applied to every pattern:

- Every step must meet the pattern's minimum state (default LIKELY).
  UNPROVEN findings never link: the evidence cannot attribute the
  access, so it cannot support a composed claim either.
  FALSE_POSITIVE findings are never emitted by the engine, but if one
  is passed in it is ignored for the same reason.
- Every step in a chain shares the same actor session
  (``test_session``): a chain describes what one actor could do, not
  what several actors did independently.
- A finding takes at most one step in a chain, and the same ordered
  tuple of findings under one pattern composes at most one chain.
- Each consecutive pair must satisfy the pattern's declared link,
  judged on the step findings' own evidence (tenant fields, function
  evidence, owner sessions) — never on a guessed causal connection.

Combined severity is reasoned from the steps, not asserted: a chain of
CONFIRMED steps under a privilege-escalating pattern is HIGH, because
each link in it is proven and the composition crosses a boundary; a
chain with any LIKELY step drops to MEDIUM; a chain under a
non-escalating pattern caps at MEDIUM. The severity reason names the
step states and the boundary crossed, so a reader can see exactly what
the label rests on.

Every chain carries the same caveat: the composition is research
evidence, not proof. The link is a hypothesis for human validation
against the step evidence — APEX does not claim the steps were
executed as a single exploit, and a chain must be reviewed step by
step before it is reported as an attack path.
"""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field

from apex.chains.patterns import DEFAULT_CHAIN_PATTERNS, ChainLink, ChainPattern
from apex.models.findings import Finding, FindingState

_STATE_RANK = {
    FindingState.FALSE_POSITIVE: 0,
    FindingState.UNPROVEN: 1,
    FindingState.LIKELY: 2,
    FindingState.CONFIRMED: 3,
}

CHAIN_CAVEAT = (
    "A chain is composed from independently collected findings: the link "
    "is a hypothesis for human validation against the step evidence, not "
    "proof that the steps were executed as a single exploit. Review each "
    "step's evidence before reporting the chain as an attack path."
)


class ChainSeverity(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class ChainStep(BaseModel):
    """One finding's place in a chain, with the evidence linking it onward."""

    finding_id: str
    finding_type: str
    finding_state: FindingState
    endpoint: str
    method: str
    resource_kind: str
    resource_value: str
    owner_session: str
    test_session: str
    evidence_dir: str | None = None
    link: str = ""


class AttackChain(BaseModel):
    """A composed chain of findings, with combined severity reasoning."""

    chain_id: str
    pattern: str
    description: str
    severity: ChainSeverity
    severity_reason: str
    steps: list[ChainStep] = Field(default_factory=list)
    actor_session: str
    sensitive_fields: list[str] = Field(default_factory=list)
    summary: str = ""
    caveat: str = CHAIN_CAVEAT

    def summary_line(self) -> str:
        return (
            f"[{self.severity.value}] {self.pattern}: {self.chain_id} "
            f"({' -> '.join(step.finding_id for step in self.steps)})"
        )


class ChainReport(BaseModel):
    """The full set of chains composed over one scan's findings."""

    chains: list[AttackChain] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)

    @property
    def high(self) -> list[AttackChain]:
        return [c for c in self.chains if c.severity == ChainSeverity.HIGH]

    def summary_lines(self) -> list[str]:
        return [chain.summary_line() for chain in self.chains]


def _step_for(finding: Finding, link: str = "") -> ChainStep:
    return ChainStep(
        finding_id=finding.finding_id,
        finding_type=finding.type.value,
        finding_state=finding.state,
        endpoint=finding.endpoint,
        method=finding.method,
        resource_kind=finding.resource_kind,
        resource_value=finding.resource_value,
        owner_session=finding.owner_session,
        test_session=finding.test_session,
        evidence_dir=finding.evidence_dir,
        link=link,
    )


def _link_text(
    link: ChainLink,
    first: Finding,
    second: Finding,
    session_tenants: dict[str, str],
) -> str | None:
    """Describe the evidence two consecutive steps share, or None.

    Returns None when the pair does not satisfy the link: the caller
    treats that as no chain, never as a weaker link.
    """
    if link == ChainLink.TENANT_EXPOSURE:
        exposed = first.resource_value
        owner_tenant = session_tenants.get(second.owner_session)
        if (
            exposed not in first.tenant.foreign_values
            or owner_tenant is None
            or owner_tenant != exposed
        ):
            return None
        return (
            f"same actor {first.test_session}; step 1's tenant evidence "
            f"names foreign tenant '{exposed}', the declared tenant of "
            f"step 2's owner {second.owner_session}"
        )
    if link == ChainLink.FUNCTION_ENUMERATION:
        if first.resource_kind != "function":
            return None
        shared = ", ".join(sorted(set(first.sensitive_fields)))
        detail = (
            f" and shared sensitive fields ({shared})"
            if shared
            else " and returned the function's data"
        )
        return (
            f"same actor {first.test_session}; step 1 invoked the privileged "
            f"function {first.endpoint} above the actor's role boundary{detail}; "
            f"step 2 then accessed {second.owner_session}'s "
            f"{second.resource_kind}={second.resource_value}"
        )
    if link == ChainLink.SAME_OWNER:
        if first.owner_session != second.owner_session:
            return None
        return (
            f"same actor {first.test_session} and same victim owner "
            f"{first.owner_session}: step 1 read the victim's data, step 2 "
            f"changed the victim's state"
        )
    return None


def _severity_for(pattern: ChainPattern, steps: list[Finding]) -> tuple[ChainSeverity, str]:
    states = [step.state for step in steps]
    all_confirmed = all(state == FindingState.CONFIRMED for state in states)
    boundary = (
        "crosses a privilege boundary"
        if pattern.escalates_privilege
        else "does not cross a privilege boundary"
    )
    if all_confirmed and pattern.escalates_privilege:
        return ChainSeverity.HIGH, (
            f"all {len(steps)} step(s) CONFIRMED and the composition {boundary}: "
            f"{pattern.description}"
        )
    if all_confirmed:
        return ChainSeverity.MEDIUM, (
            f"all {len(steps)} step(s) CONFIRMED, but the composition {boundary}: "
            f"{pattern.description}"
        )
    weakest = min(states, key=lambda state: _STATE_RANK[state])
    return ChainSeverity.MEDIUM if pattern.escalates_privilege else ChainSeverity.LOW, (
        f"weakest step is {weakest.value}; the composition {boundary}: {pattern.description}"
    )


def _chain_for(
    chain_id: str,
    pattern: ChainPattern,
    steps: list[Finding],
    link_texts: list[str],
) -> AttackChain:
    severity, reason = _severity_for(pattern, steps)
    actor = steps[0].test_session
    chain_steps = [
        _step_for(finding, link_texts[index - 1] if index else "")
        for index, finding in enumerate(steps)
    ]
    sensitive = sorted({field for finding in steps for field in finding.sensitive_fields})
    parts = [
        f"step {index + 1}: {finding.type.value} {finding.method} {finding.endpoint} "
        f"({finding.finding_id}, {finding.state.value})"
        for index, finding in enumerate(steps)
    ]
    return AttackChain(
        chain_id=chain_id,
        pattern=pattern.name,
        description=pattern.description,
        severity=severity,
        severity_reason=reason,
        steps=chain_steps,
        actor_session=actor,
        sensitive_fields=sensitive,
        summary=(
            f"session {actor} — " + "; ".join(parts)
            + f". Combined severity {severity.value}: {reason}"
        ),
        caveat=CHAIN_CAVEAT,
    )


def _find_sequences(
    pattern: ChainPattern,
    eligible: list[Finding],
    session_tenants: dict[str, str],
) -> list[tuple[list[Finding], list[str]]]:
    """All finding tuples matching one pattern's sequence and links.

    Backtracking search over the pattern's positions: each step must be
    of an allowed type for its position, share the actor with the steps
    before it, and satisfy the declared link to the step before it.
    Patterns are two steps in V6, but the search handles longer
    sequences the same way.
    """
    found: list[tuple[list[Finding], list[str]]] = []
    partial: list[Finding] = []
    partial_links: list[str] = []

    def search(position: int) -> None:
        if position == len(pattern.sequence):
            found.append((list(partial), list(partial_links)))
            return
        for finding in eligible:
            if finding in partial:
                continue
            if finding.type not in pattern.sequence[position]:
                continue
            if partial and finding.test_session != partial[0].test_session:
                continue
            link_text = ""
            if partial:
                resolved = _link_text(
                    pattern.links[position - 1], partial[-1], finding, session_tenants
                )
                if resolved is None:
                    continue
                link_text = resolved
            partial.append(finding)
            if link_text:
                partial_links.append(link_text)
            search(position + 1)
            partial.pop()
            if link_text:
                partial_links.pop()

    search(0)
    return found


def compose_chains(
    findings: list[Finding],
    patterns: list[ChainPattern] | None = None,
    session_tenants: dict[str, str] | None = None,
) -> ChainReport:
    """Link a scan's findings into attack chains under declarative patterns.

    ``session_tenants`` maps session names to declared tenant ids; it
    is needed only by tenant-exposure links, and a pattern using one
    produces no chains without it. Findings are considered in
    finding-id order, so composition is deterministic across runs.
    """
    active = list(patterns) if patterns is not None else list(DEFAULT_CHAIN_PATTERNS)
    tenants = dict(session_tenants or {})
    ordered = sorted(findings, key=lambda finding: finding.finding_id)
    chains: list[AttackChain] = []
    notes: list[str] = []
    seen: set[tuple[str, tuple[str, ...]]] = set()
    needs_tenants = any(
        ChainLink.TENANT_EXPOSURE in pattern.links for pattern in active
    )
    if needs_tenants and not tenants:
        notes.append(
            "tenant-exposure links need session tenant metadata; none was "
            "supplied, so the tenant-enumeration pattern produced no chains"
        )
    for pattern in active:
        minimum_rank = _STATE_RANK[pattern.minimum_state]
        eligible = [
            finding
            for finding in ordered
            if finding.state != FindingState.FALSE_POSITIVE
            and _STATE_RANK[finding.state] >= minimum_rank
        ]
        for steps, link_texts in _find_sequences(pattern, eligible, tenants):
            key = (pattern.name, tuple(f.finding_id for f in steps))
            if key in seen:
                continue
            seen.add(key)
            chains.append(
                _chain_for(
                    f"CHAIN-{len(chains) + 1:04d}",
                    pattern,
                    steps,
                    link_texts,
                )
            )
    if not chains:
        notes.append(
            "no findings composed into chains — the collected evidence "
            "satisfies no chain pattern"
        )
    return ChainReport(chains=chains, notes=notes)
