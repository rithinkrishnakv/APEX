"""Invariant evaluation over a scan's collected findings.

The evaluator is pure analysis: it takes the findings the BOLA, BFLA,
role-boundary, tenant-isolation, and workflow passes already produced
and judges each declarative rule against them. It sends no requests and
reclassifies nothing — a finding's state stands; the report says which
expectations that evidence violates.

Status per rule:

- ``VIOLATED`` — at least one finding of a covered type meets the
  rule's minimum state. Each such finding becomes one violation entry
  naming the exact endpoint, actor, and evidence behind it.
- ``INCONCLUSIVE`` — the only matching findings sit below the minimum
  state (for example UNPROVEN access whose ownership could not be
  established). The access was observed; the rule cannot be judged.
- ``HOLDS`` — no finding of a covered type was produced. When the scan
  produced no matching findings at all, the report says so explicitly:
  the rule was not exercised, not proven safe.

Content-sensitivity gate: a violation whose underlying finding shared
no sensitive fields carries a note saying so. A privileged function
that returns identical non-sensitive content to every caller can
confirm as BFLA under the body-equivalence standard, and the invariant
report must not let that read as a confirmed leak of privileged data
without a human reviewing what was actually exposed. The gate is a
report annotation, not a reclassification.
"""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field

from apex.invariants.rules import DEFAULT_INVARIANT_RULES, InvariantRule
from apex.models.findings import Finding, FindingState, FindingType

_STATE_RANK = {
    FindingState.FALSE_POSITIVE: 0,
    FindingState.UNPROVEN: 1,
    FindingState.LIKELY: 2,
    FindingState.CONFIRMED: 3,
}


class InvariantStatus(str, Enum):
    HOLDS = "HOLDS"
    VIOLATED = "VIOLATED"
    INCONCLUSIVE = "INCONCLUSIVE"


class InvariantViolation(BaseModel):
    """One finding's violation of one rule, with the evidence behind it."""

    rule_name: str
    finding_id: str
    finding_type: str
    finding_state: FindingState
    endpoint: str
    method: str
    resource_kind: str
    resource_value: str
    owner_session: str
    test_session: str
    sensitive_fields: list[str] = Field(default_factory=list)
    sensitivity_note: str | None = None
    summary: str = ""


class RuleEvaluation(BaseModel):
    """One rule's verdict over the scan's findings."""

    rule: InvariantRule
    status: InvariantStatus
    violations: list[InvariantViolation] = Field(default_factory=list)
    inconclusive_finding_ids: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)

    def summary_line(self) -> str:
        if self.status == InvariantStatus.VIOLATED:
            return (
                f"[{self.status.value}] {self.rule.name}: "
                f"{len(self.violations)} violation(s) — "
                + ", ".join(v.finding_id for v in self.violations)
            )
        if self.status == InvariantStatus.INCONCLUSIVE:
            return (
                f"[{self.status.value}] {self.rule.name}: "
                f"{len(self.inconclusive_finding_ids)} inconclusive finding(s) — "
                + ", ".join(self.inconclusive_finding_ids)
            )
        return f"[{self.status.value}] {self.rule.name}"


class InvariantReport(BaseModel):
    """The full per-rule verdict for one scan."""

    evaluations: list[RuleEvaluation] = Field(default_factory=list)

    @property
    def violated(self) -> list[RuleEvaluation]:
        return [e for e in self.evaluations if e.status == InvariantStatus.VIOLATED]

    @property
    def inconclusive(self) -> list[RuleEvaluation]:
        return [e for e in self.evaluations if e.status == InvariantStatus.INCONCLUSIVE]

    @property
    def holds(self) -> list[RuleEvaluation]:
        return [e for e in self.evaluations if e.status == InvariantStatus.HOLDS]

    def summary_lines(self) -> list[str]:
        return [evaluation.summary_line() for evaluation in self.evaluations]


def _violation_for(rule: InvariantRule, finding: Finding) -> InvariantViolation:
    sensitive = list(finding.sensitive_fields)
    note = None
    if not sensitive:
        if finding.type == FindingType.WORKFLOW_MUTATION:
            note = (
                "the transition changed state, but no sensitive fields were "
                "involved in the underlying evidence — review whether the "
                "changed state is actually privileged before treating this "
                "as a confirmed authorization failure"
            )
        else:
            note = (
                "no sensitive fields were shared in the underlying evidence — "
                "review whether the exposed content is actually privileged before "
                "treating this as a confirmed authorization failure"
            )
    return InvariantViolation(
        rule_name=rule.name,
        finding_id=finding.finding_id,
        finding_type=finding.type.value,
        finding_state=finding.state,
        endpoint=finding.endpoint,
        method=finding.method,
        resource_kind=finding.resource_kind,
        resource_value=finding.resource_value,
        owner_session=finding.owner_session,
        test_session=finding.test_session,
        sensitive_fields=sensitive,
        sensitivity_note=note,
        summary=(
            f"{finding.type.value} {finding.method} {finding.endpoint}: "
            f"session {finding.test_session} accessed {finding.owner_session}'s "
            f"{finding.resource_kind}={finding.resource_value} "
            f"({finding.state.value}; {finding.reason})"
        ),
    )


def evaluate_invariants(
    findings: list[Finding],
    rules: list[InvariantRule] | None = None,
) -> InvariantReport:
    """Judge each rule against the findings a scan collected.

    Findings of a rule's covered types at or above its minimum state
    are violations; findings below it are inconclusive evidence for
    that rule; a rule with no matching findings holds, with a note when
    the scan never exercised it. ``FALSE_POSITIVE`` findings are never
    emitted by the engine, but if one is passed in it is ignored: an
    experiment that established no unauthorized access cannot violate
    an invariant.
    """
    active = list(rules) if rules is not None else list(DEFAULT_INVARIANT_RULES)
    evaluations: list[RuleEvaluation] = []
    for rule in active:
        minimum_rank = _STATE_RANK[rule.minimum_state]
        matched = [
            finding
            for finding in findings
            if finding.type in rule.finding_types
            and finding.state != FindingState.FALSE_POSITIVE
        ]
        violations = [
            _violation_for(rule, finding)
            for finding in matched
            if _STATE_RANK[finding.state] >= minimum_rank
        ]
        inconclusive = [
            finding.finding_id
            for finding in matched
            if _STATE_RANK[finding.state] < minimum_rank
        ]
        notes: list[str] = []
        if not matched:
            notes.append(
                "no findings of the covered types were produced — "
                "the rule was not exercised by this scan"
            )
        if inconclusive:
            notes.append(
                "matching findings exist below the rule's minimum state; "
                "the access was observed but the evidence cannot attribute it"
            )
        if violations:
            status = InvariantStatus.VIOLATED
        elif inconclusive:
            status = InvariantStatus.INCONCLUSIVE
        else:
            status = InvariantStatus.HOLDS
        evaluations.append(
            RuleEvaluation(
                rule=rule,
                status=status,
                violations=violations,
                inconclusive_finding_ids=inconclusive,
                notes=notes,
            )
        )
    return InvariantReport(evaluations=evaluations)
