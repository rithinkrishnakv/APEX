"""Declarative attack-chain patterns.

A pattern is data, not code: a name, a plain-language description of
the escalation it composes, the finding types allowed at each step of
the chain, the evidence link each consecutive pair of steps must share,
and the minimum finding state that may take part. The built-in patterns
cover the three compositions the earlier modules make observable —
tenant enumeration feeding object access, privileged-function use
feeding object access, and read access against a victim feeding write
access against the same victim. Researchers can supply their own
pattern set as a JSON file (see ``load_chain_patterns``) to express
project-specific compositions in the same shape, reusing the composer.

Patterns are inputs to an analysis, like the invariant rules and role
matrix before them: APEX never derives a pattern from an observed
response. A pattern only judges evidence the scan already collected,
and a chain it produces is a hypothesis for human validation — the
link says what the step evidence shows, never that the steps were
executed as one exploit.
"""

from __future__ import annotations

import json
from enum import Enum
from pathlib import Path

from pydantic import BaseModel, Field, model_validator

from apex.models.findings import FindingState, FindingType


class ChainLink(str, Enum):
    """The evidence two consecutive chain steps must share.

    ``TENANT_EXPOSURE`` — the first step's evidence names a foreign
    tenant, and the second step's owner belongs to that tenant: the
    enumeration exposed whose objects to target next.
    ``FUNCTION_ENUMERATION`` — the first step is a privileged function
    the actor invoked above its role boundary, and the second step is
    object access by the same actor: the function use shows the actor
    already operating above its authorization before reaching for
    another session's object.
    ``SAME_OWNER`` — both steps target the same victim owner session:
    read access against a victim composed with write access against
    the same victim.
    """

    TENANT_EXPOSURE = "tenant-exposure"
    FUNCTION_ENUMERATION = "function-enumeration"
    SAME_OWNER = "same-owner"


class ChainPattern(BaseModel):
    """One declarative attack-chain composition.

    ``sequence`` names, per chain position, the finding types allowed
    there. ``links`` names, per consecutive pair of positions, the
    evidence the two steps must share. ``minimum_state`` is the weakest
    finding state that may take part — findings below it (for example
    UNPROVEN findings under a LIKELY minimum) never link, because the
    evidence cannot attribute the access. ``escalates_privilege`` marks
    patterns whose composition crosses a privilege boundary (read to
    write, cross-tenant to object, member function use to another
    session's object); it drives the combined-severity reasoning, not
    the linking.
    """

    name: str
    description: str
    sequence: list[list[FindingType]] = Field(default_factory=list)
    links: list[ChainLink] = Field(default_factory=list)
    minimum_state: FindingState = FindingState.LIKELY
    escalates_privilege: bool = True

    @model_validator(mode="after")
    def _check_shape(self) -> ChainPattern:
        if len(self.sequence) < 2:
            raise ValueError(
                f"chain pattern '{self.name}' needs at least two steps in its sequence"
            )
        if len(self.links) != len(self.sequence) - 1:
            raise ValueError(
                f"chain pattern '{self.name}' needs one link per consecutive "
                f"step pair ({len(self.sequence) - 1}), got {len(self.links)}"
            )
        return self


DEFAULT_CHAIN_PATTERNS: list[ChainPattern] = [
    ChainPattern(
        name="tenant-enumeration-to-object-access",
        description=(
            "The actor enumerates another tenant's users, then reads an "
            "object belonging to a session of that tenant."
        ),
        sequence=[[FindingType.TENANT_ISOLATION], [FindingType.BOLA]],
        links=[ChainLink.TENANT_EXPOSURE],
    ),
    ChainPattern(
        name="function-enumeration-to-object-access",
        description=(
            "The actor invokes a privileged function above its role "
            "boundary, then reads another session's object."
        ),
        sequence=[[FindingType.BFLA, FindingType.ROLE_BOUNDARY], [FindingType.BOLA]],
        links=[ChainLink.FUNCTION_ENUMERATION],
    ),
    ChainPattern(
        name="read-to-write-same-victim",
        description=(
            "The actor reads a victim's object, then changes state on a "
            "resource belonging to the same victim."
        ),
        sequence=[[FindingType.BOLA], [FindingType.WORKFLOW_MUTATION]],
        links=[ChainLink.SAME_OWNER],
    ),
]


def load_chain_patterns(path: str | Path) -> list[ChainPattern]:
    """Load a researcher-supplied pattern set from a JSON file.

    The file holds a JSON array of pattern objects in the same shape as
    ``ChainPattern`` (``name``, ``description``, ``sequence``,
    ``links``, optional ``minimum_state`` and ``escalates_privilege``).
    Any malformed file raises ``ValueError``; the caller decides whether
    to fail the scan or fall back to defaults.
    """
    patterns_path = Path(path)
    try:
        data = json.loads(patterns_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot load chain patterns from {patterns_path}: {exc}") from exc
    if not isinstance(data, list):
        raise ValueError(
            f"chain patterns file {patterns_path} must contain a JSON array of pattern objects"
        )
    try:
        return [ChainPattern.model_validate(item) for item in data]
    except ValueError as exc:
        raise ValueError(f"invalid chain patterns in {patterns_path}: {exc}") from exc
