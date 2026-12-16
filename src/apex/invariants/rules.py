"""Declarative invariant rules.

A rule is data, not code: a name, a plain-language expectation, the
finding types whose confirmed evidence can violate it, and the minimum
finding state that counts as a violation. The built-in rules cover the
four authorization properties the earlier modules test; researchers can
supply their own rule set as a JSON file (see ``load_invariant_rules``)
to express project-specific expectations in the same shape, reusing the
same evaluator.

Rules are inputs to an experiment, like the role matrix and tenant
boundaries before them: APEX never derives a rule from an observed
response. A rule only judges evidence the scan already collected.
"""

from __future__ import annotations

import json
from pathlib import Path

from pydantic import BaseModel, Field

from apex.models.findings import FindingState, FindingType


class InvariantRule(BaseModel):
    """One declarative authorization expectation.

    ``finding_types`` names the finding types whose evidence can violate
    the rule. ``minimum_state`` is the weakest finding state that still
    counts as a violation — findings below it (for example UNPROVEN
    findings under a LIKELY minimum) leave the rule INCONCLUSIVE rather
    than violated, because the evidence cannot attribute the access.
    """

    name: str
    description: str
    finding_types: list[FindingType] = Field(default_factory=list)
    minimum_state: FindingState = FindingState.LIKELY


DEFAULT_INVARIANT_RULES: list[InvariantRule] = [
    InvariantRule(
        name="owner-only-read",
        description="Only a resource's owner session may receive its representation.",
        finding_types=[FindingType.BOLA],
    ),
    InvariantRule(
        name="role-ceiling",
        description="A session may not invoke a function or receive data above its role ceiling.",
        finding_types=[FindingType.BFLA, FindingType.ROLE_BOUNDARY],
    ),
    InvariantRule(
        name="tenant-containment",
        description="A response may not carry tenant fields naming a foreign tenant.",
        finding_types=[FindingType.TENANT_ISOLATION],
    ),
    InvariantRule(
        name="owner-only-write",
        description="Only a resource's owner session may change a resource's state.",
        finding_types=[FindingType.WORKFLOW_MUTATION, FindingType.BOPLA],
    ),
    InvariantRule(
        name="credential-integrity",
        description="Only a valid, expected credential may resolve to a session identity.",
        finding_types=[FindingType.TOKEN_CONFUSION],
    ),
]


def load_invariant_rules(path: str | Path) -> list[InvariantRule]:
    """Load a researcher-supplied rule set from a JSON file.

    The file holds a JSON array of rule objects in the same shape as
    ``InvariantRule`` (``name``, ``description``, ``finding_types``,
    optional ``minimum_state``). Any malformed file raises ``ValueError``;
    the caller decides whether to fail the scan or fall back to defaults.
    """
    rules_path = Path(path)
    try:
        data = json.loads(rules_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot load invariant rules from {rules_path}: {exc}") from exc
    if not isinstance(data, list):
        raise ValueError(
            f"invariant rules file {rules_path} must contain a JSON array of rule objects"
        )
    try:
        return [InvariantRule.model_validate(item) for item in data]
    except ValueError as exc:
        raise ValueError(f"invalid invariant rules in {rules_path}: {exc}") from exc
