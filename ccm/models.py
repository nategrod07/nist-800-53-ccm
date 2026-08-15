"""Core data types shared by the catalog, collectors, engine, and reporter.

The shape of these types follows how NIST SP 800-53A actually structures an
assessment: a control is graded by one or more "assessment objectives" (also
called determination statements) rather than a single boolean. A control
with two objectives where one passes and one fails is PARTIAL, not FAIL.
That distinction is what an auditor would actually report, so the model
preserves it instead of collapsing it away.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum


class ObjectiveStatus(str, Enum):
    """Result of a single piece of evidence collection.

    NOT_COLLECTED is kept separate from FAIL on purpose: it means the
    collector couldn't determine an answer (needs sudo, the relevant tool
    isn't installed, etc.), not that the system failed a check. Conflating
    the two would let missing evidence quietly count as a violation, or
    worse, quietly count as compliant.
    """

    PASS = "PASS"
    FAIL = "FAIL"
    NOT_COLLECTED = "NOT_COLLECTED"


class ControlStatus(str, Enum):
    """Aggregated result for a whole control, rolled up from its objectives."""

    PASS = "PASS"
    PARTIAL = "PARTIAL"
    FAIL = "FAIL"
    NOT_COLLECTED = "NOT_COLLECTED"


@dataclass(frozen=True)
class Control:
    """A single catalog entry: what a control requires and how to check it.

    `collector` is a dotted path ("module.function") resolved at run time by
    the assessment engine, so the catalog can add or re-map controls to new
    collector functions without touching engine code.
    """

    id: str
    family: str
    title: str
    description: str
    collector: str
    remediation: str = ""


@dataclass(frozen=True)
class AssessmentObjective:
    """One determination statement's worth of evidence for a control."""

    description: str
    status: ObjectiveStatus
    evidence: str
    remediation: str = ""


@dataclass(frozen=True)
class ControlResult:
    """The outcome of assessing one control, made up of its objectives."""

    control: Control
    objectives: list[AssessmentObjective]
    collected_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def status(self) -> ControlStatus:
        statuses = {objective.status for objective in self.objectives}

        if statuses == {ObjectiveStatus.PASS}:
            return ControlStatus.PASS
        if statuses == {ObjectiveStatus.FAIL}:
            return ControlStatus.FAIL
        if statuses == {ObjectiveStatus.NOT_COLLECTED}:
            return ControlStatus.NOT_COLLECTED
        # Any other mix (some pass, some fail, some uncollected) counts as
        # partial. Compliance rarely fits cleanly into two buckets.
        return ControlStatus.PARTIAL


@dataclass(frozen=True)
class RunMetadata:
    """Context about the machine and moment an assessment ran, for the report."""

    generated_at: datetime
    hostname: str
    os_version: str
    ran_as_root: bool


@dataclass(frozen=True)
class AssessmentRun:
    """A complete assessment: the results plus enough context to audit them."""

    metadata: RunMetadata
    results: list[ControlResult]
