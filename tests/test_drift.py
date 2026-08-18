"""Tests for ccm/drift.py: diffing two assessment runs control by control."""

from datetime import datetime, timezone

import pytest

from ccm.drift import DriftKind, _classify, compare_runs
from ccm.models import (
    AssessmentObjective,
    AssessmentRun,
    Control,
    ControlResult,
    ControlStatus,
    ObjectiveStatus,
    RunMetadata,
)


def _control(id_: str, family: str = "AC", title: str = "Test Title") -> Control:
    return Control(id=id_, family=family, title=title, description="A test control.", collector="tests.x.y")


def _result(control: Control, status: ObjectiveStatus) -> ControlResult:
    objective = AssessmentObjective(description="obj", status=status, evidence="ev")
    return ControlResult(control=control, objectives=[objective], collected_at=datetime(2026, 1, 1, tzinfo=timezone.utc))


def _run(results: list, when: datetime) -> AssessmentRun:
    metadata = RunMetadata(generated_at=when, hostname="test-host", os_version="macOS 0.0", ran_as_root=False)
    return AssessmentRun(metadata=metadata, results=results)


# --- _classify --------------------------------------------------------


@pytest.mark.parametrize(
    "previous,current,expected",
    [
        (None, ControlStatus.PASS, DriftKind.NEW),
        (ControlStatus.PASS, None, DriftKind.REMOVED),
        (ControlStatus.PASS, ControlStatus.PASS, DriftKind.UNCHANGED),
        (ControlStatus.FAIL, ControlStatus.FAIL, DriftKind.UNCHANGED),
        (ControlStatus.FAIL, ControlStatus.PASS, DriftKind.IMPROVED),
        (ControlStatus.FAIL, ControlStatus.PARTIAL, DriftKind.IMPROVED),
        (ControlStatus.PARTIAL, ControlStatus.PASS, DriftKind.IMPROVED),
        (ControlStatus.PASS, ControlStatus.FAIL, DriftKind.REGRESSED),
        (ControlStatus.PASS, ControlStatus.PARTIAL, DriftKind.REGRESSED),
        (ControlStatus.PARTIAL, ControlStatus.FAIL, DriftKind.REGRESSED),
        (ControlStatus.NOT_COLLECTED, ControlStatus.PASS, DriftKind.EVIDENCE_CHANGED),
        (ControlStatus.PASS, ControlStatus.NOT_COLLECTED, DriftKind.EVIDENCE_CHANGED),
        (ControlStatus.NOT_COLLECTED, ControlStatus.FAIL, DriftKind.EVIDENCE_CHANGED),
        (ControlStatus.NOT_COLLECTED, ControlStatus.NOT_COLLECTED, DriftKind.UNCHANGED),
    ],
)
def test_classify(previous, current, expected):
    assert _classify(previous, current) == expected


# --- compare_runs -------------------------------------------------------


def test_compare_runs_end_to_end():
    when_a = datetime(2026, 1, 1, tzinfo=timezone.utc)
    when_b = datetime(2026, 1, 8, tzinfo=timezone.utc)

    ac2 = _control("AC-2")
    ac6 = _control("AC-6")
    ac7_new = _control("AC-7")

    previous = _run(
        [
            _result(ac2, ObjectiveStatus.PASS),
            _result(ac6, ObjectiveStatus.FAIL),
        ],
        when_a,
    )
    current = _run(
        [
            _result(ac2, ObjectiveStatus.FAIL),  # regressed
            _result(ac7_new, ObjectiveStatus.PASS),  # new
            # ac6 is missing from current: removed
        ],
        when_b,
    )

    drifts = compare_runs(previous, current)
    by_id = {drift.control_id: drift for drift in drifts}

    assert by_id["AC-2"].kind == DriftKind.REGRESSED
    assert by_id["AC-2"].previous_status == ControlStatus.PASS
    assert by_id["AC-2"].current_status == ControlStatus.FAIL

    assert by_id["AC-6"].kind == DriftKind.REMOVED
    assert by_id["AC-6"].current_status is None

    assert by_id["AC-7"].kind == DriftKind.NEW
    assert by_id["AC-7"].previous_status is None

    assert len(drifts) == 3


def test_compare_runs_sorts_by_control_id():
    controls = [_control("AC-11"), _control("AC-2"), _control("AC-6")]
    when = datetime(2026, 1, 1, tzinfo=timezone.utc)
    run = _run([_result(c, ObjectiveStatus.PASS) for c in controls], when)

    drifts = compare_runs(run, run)

    assert [drift.control_id for drift in drifts] == ["AC-2", "AC-6", "AC-11"]
