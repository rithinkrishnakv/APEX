"""Declarative authorization invariants (V5).

An invariant is a reusable, researcher-declared authorization expectation
— owner-only access, role ceilings, tenant containment — evaluated over
the findings every earlier module collected in a scan. A rule names the
finding types that can violate it and the minimum finding state that
counts as a violation; it never re-runs an experiment and never
reclassifies a finding. The report it produces is a second-layer
judgement: which expectations held, which were violated, and which
could not be judged from the evidence collected.
"""

from __future__ import annotations

from apex.invariants.engine import (
    InvariantReport,
    InvariantStatus,
    InvariantViolation,
    RuleEvaluation,
    evaluate_invariants,
)
from apex.invariants.rules import (
    DEFAULT_INVARIANT_RULES,
    InvariantRule,
    load_invariant_rules,
)

__all__ = [
    "DEFAULT_INVARIANT_RULES",
    "InvariantReport",
    "InvariantRule",
    "InvariantStatus",
    "InvariantViolation",
    "RuleEvaluation",
    "evaluate_invariants",
    "load_invariant_rules",
]
