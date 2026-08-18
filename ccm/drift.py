"""Compares two assessment runs to find what changed between them.

This is what makes the tool actually continuous. `ccm assess` on its own
only ever describes a single point in time; comparing consecutive runs is
what surfaces a control that quietly started failing, or confirms that a
fix actually worked.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from ccm.control_ids import control_sort_key
from ccm.models import AssessmentRun, ControlStatus


class DriftKind(str, Enum):
    """How a control's status changed between two runs."""

    NEW = "new"
    REMOVED = "removed"
    UNCHANGED = "unchanged"
    IMPROVED = "improved"
    REGRESSED = "regressed"
    # Either side is NOT_COLLECTED: a visibility change, not necessarily a
    # real security change, so it's kept separate from improved/regressed.
    EVIDENCE_CHANGED = "evidence_changed"


_SEVERITY_RANK = {
    ControlStatus.FAIL: 0,
    ControlStatus.PARTIAL: 1,
    ControlStatus.PASS: 2,
}


@dataclass(frozen=True)
class ControlDrift:
    """One control's status change (or lack of one) between two runs."""

    control_id: str
    title: str
    family: str
    previous_status: ControlStatus | None
    current_status: ControlStatus | None
    kind: DriftKind


def compare_runs(previous: AssessmentRun, current: AssessmentRun) -> list[ControlDrift]:
    """Diff two assessment runs control by control.

    Compares by control ID rather than position, so this stays correct
    even if the catalog gained or dropped controls between the two runs.
    """

    previous_by_id = {result.control.id: result for result in previous.results}
    current_by_id = {result.control.id: result for result in current.results}

    drifts = []
    for control_id in sorted(set(previous_by_id) | set(current_by_id), key=control_sort_key):
        prev_result = previous_by_id.get(control_id)
        curr_result = current_by_id.get(control_id)
        reference = curr_result or prev_result

        drifts.append(
            ControlDrift(
                control_id=control_id,
                title=reference.control.title,
                family=reference.control.family,
                previous_status=prev_result.status if prev_result else None,
                current_status=curr_result.status if curr_result else None,
                kind=_classify(
                    prev_result.status if prev_result else None,
                    curr_result.status if curr_result else None,
                ),
            )
        )
    return drifts


def _classify(previous: ControlStatus | None, current: ControlStatus | None) -> DriftKind:
    if previous is None:
        return DriftKind.NEW
    if current is None:
        return DriftKind.REMOVED
    if previous == current:
        return DriftKind.UNCHANGED
    if ControlStatus.NOT_COLLECTED in (previous, current):
        return DriftKind.EVIDENCE_CHANGED
    if _SEVERITY_RANK[current] > _SEVERITY_RANK[previous]:
        return DriftKind.IMPROVED
    return DriftKind.REGRESSED
