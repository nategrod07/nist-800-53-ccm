"""Tests for the status-aggregation logic in ccm/models.py.

This is the one piece of business logic worth unit testing in isolation:
how a control's overall status rolls up from its individual objectives.
"""

from ccm.models import AssessmentObjective, Control, ControlResult, ControlStatus, ObjectiveStatus

_CONTROL = Control(
    id="TEST-1",
    family="TEST",
    title="Test Control",
    description="A control used only in tests.",
    collector="tests.does_not_matter.unused",
)


def _objective(status: ObjectiveStatus) -> AssessmentObjective:
    return AssessmentObjective(description="objective", status=status, evidence="evidence")


def test_all_pass_is_pass():
    result = ControlResult(control=_CONTROL, objectives=[_objective(ObjectiveStatus.PASS), _objective(ObjectiveStatus.PASS)])
    assert result.status == ControlStatus.PASS


def test_all_fail_is_fail():
    result = ControlResult(control=_CONTROL, objectives=[_objective(ObjectiveStatus.FAIL)])
    assert result.status == ControlStatus.FAIL


def test_all_not_collected_is_not_collected():
    result = ControlResult(control=_CONTROL, objectives=[_objective(ObjectiveStatus.NOT_COLLECTED)])
    assert result.status == ControlStatus.NOT_COLLECTED


def test_mixed_pass_and_fail_is_partial():
    result = ControlResult(
        control=_CONTROL, objectives=[_objective(ObjectiveStatus.PASS), _objective(ObjectiveStatus.FAIL)]
    )
    assert result.status == ControlStatus.PARTIAL


def test_mixed_pass_and_not_collected_is_partial():
    result = ControlResult(
        control=_CONTROL, objectives=[_objective(ObjectiveStatus.PASS), _objective(ObjectiveStatus.NOT_COLLECTED)]
    )
    assert result.status == ControlStatus.PARTIAL
