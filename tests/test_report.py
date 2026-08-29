"""Tests for ccm/report.py: Markdown rendering for the SSP summary and POA&M."""

from datetime import datetime, timezone

from ccm.drift import compare_runs
from ccm.models import (
    AssessmentObjective,
    AssessmentRun,
    Control,
    ControlResult,
    ObjectiveStatus,
    RunMetadata,
)
from ccm.report import _escape_pipe, render_drift_report, render_poam, render_ssp_report
from ccm.target import MACOS
from tests.fakes import make_control


def _control(id_: str, family: str, title: str = "Test Title", remediation: str = "") -> Control:
    return make_control(id_=id_, family=family, title=title, remediation=remediation)


def _objective(status: ObjectiveStatus, description: str = "obj", evidence: str = "ev", remediation: str = "") -> AssessmentObjective:
    return AssessmentObjective(description=description, status=status, evidence=evidence, remediation=remediation)


def _result(control: Control, *objectives: AssessmentObjective) -> ControlResult:
    # The engine resolves platform-specific remediation onto the result;
    # these tests stand in for that with the control's macOS entry.
    implementation = control.implementation_for(MACOS)
    return ControlResult(
        control=control,
        objectives=list(objectives),
        collected_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        remediation=implementation.remediation if implementation else "",
    )


def _run(results: list, ran_as_root: bool = False) -> AssessmentRun:
    metadata = RunMetadata(
        generated_at=datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc),
        hostname="test-host",
        os_version="macOS 0.0",
        ran_as_root=ran_as_root,
    )
    return AssessmentRun(metadata=metadata, results=results)


# --- _escape_pipe ----------------------------------------------------------


def test_escape_pipe_escapes_pipes_and_newlines():
    assert _escape_pipe("a | b\nc") == "a \\| b c"


# --- render_ssp_report -----------------------------------------------------


def test_ssp_report_includes_metadata_and_summary_counts():
    control = _control("SC-28", "SC", "Protection of Information at Rest")
    run = _run([_result(control, _objective(ObjectiveStatus.PASS))], ran_as_root=True)

    report = render_ssp_report(run)

    assert "test-host" in report
    assert "macOS 0.0" in report
    assert "Collected with elevated privileges:** yes" in report
    assert "| PASS | 1 |" in report
    assert "| **Total** | **1** |" in report


def test_ssp_report_orders_controls_numerically_within_family():
    controls = [_control("AC-11", "AC"), _control("AC-2", "AC"), _control("AC-6", "AC")]
    run = _run([_result(c, _objective(ObjectiveStatus.PASS)) for c in controls])

    report = render_ssp_report(run)

    assert report.index("AC-2:") < report.index("AC-6:") < report.index("AC-11:")


def test_ssp_report_groups_by_family_with_readable_names():
    control = _control("AC-2", "AC")
    run = _run([_result(control, _objective(ObjectiveStatus.PASS))])

    report = render_ssp_report(run)

    assert "### AC: Access Control" in report


def test_ssp_report_control_heading_shows_rolled_up_status():
    control = _control("AC-11", "AC", "Session Lock")
    result = _result(control, _objective(ObjectiveStatus.PASS), _objective(ObjectiveStatus.FAIL))
    run = _run([result])

    report = render_ssp_report(run)

    assert "#### AC-11: Session Lock (PARTIAL)" in report


def test_ssp_report_escapes_pipe_characters_in_evidence():
    control = _control("AC-2", "AC")
    result = _result(control, _objective(ObjectiveStatus.FAIL, evidence="value | with pipe"))
    run = _run([result])

    report = render_ssp_report(run)

    assert "value \\| with pipe" in report


# --- render_poam -------------------------------------------------------


def test_poam_reports_no_open_items_when_everything_passes():
    control = _control("AC-2", "AC")
    run = _run([_result(control, _objective(ObjectiveStatus.PASS))])

    poam = render_poam(run)

    assert "No open items" in poam
    assert "POAM-" not in poam


def test_poam_skips_passing_objectives_within_a_partial_control():
    control = _control("AC-11", "AC", "Session Lock")
    result = _result(
        control,
        _objective(ObjectiveStatus.PASS, description="the password prompt delay check"),
        _objective(ObjectiveStatus.FAIL, description="the resume-requires-password check"),
    )
    run = _run([result])

    poam = render_poam(run)

    assert "the password prompt delay check" not in poam
    assert "the resume-requires-password check" in poam
    assert "POAM-001" in poam
    assert "POAM-002" not in poam


def test_poam_numbers_items_sequentially_across_controls():
    control_a = _control("AC-2", "AC")
    control_b = _control("AC-6", "AC")
    run = _run(
        [
            _result(control_a, _objective(ObjectiveStatus.FAIL)),
            _result(control_b, _objective(ObjectiveStatus.FAIL)),
        ]
    )

    poam = render_poam(run)

    assert "POAM-001" in poam
    assert "POAM-002" in poam


def test_poam_remediation_prefers_objective_over_control_level():
    control = _control("AC-2", "AC", remediation="control-level remediation")
    result = _result(control, _objective(ObjectiveStatus.FAIL, remediation="objective-level remediation"))
    run = _run([result])

    poam = render_poam(run)

    assert "objective-level remediation" in poam
    assert "control-level remediation" not in poam


def test_poam_falls_back_to_control_remediation_then_default_text():
    control_with_remediation = _control("AC-2", "AC", remediation="control-level remediation")
    control_without = _control("AC-6", "AC", remediation="")
    run = _run(
        [
            _result(control_with_remediation, _objective(ObjectiveStatus.FAIL)),
            _result(control_without, _objective(ObjectiveStatus.FAIL)),
        ]
    )

    poam = render_poam(run)

    assert "control-level remediation" in poam
    assert "See control remediation guidance." in poam


# --- render_drift_report -----------------------------------------------


def _run_at(results: list, when: datetime) -> AssessmentRun:
    metadata = RunMetadata(generated_at=when, hostname="test-host", os_version="macOS 0.0", ran_as_root=False)
    return AssessmentRun(metadata=metadata, results=results)


def test_drift_report_shows_regression():
    control = _control("AC-2", "AC", "Account Management")
    previous = _run_at([_result(control, _objective(ObjectiveStatus.PASS))], datetime(2026, 1, 1, tzinfo=timezone.utc))
    current = _run_at([_result(control, _objective(ObjectiveStatus.FAIL))], datetime(2026, 1, 8, tzinfo=timezone.utc))

    report = render_drift_report(previous, current, compare_runs(previous, current))

    assert "## Regressed" in report
    assert "AC-2: Account Management" in report
    assert "| PASS | FAIL |" in report


def test_drift_report_omits_empty_sections():
    control = _control("AC-2", "AC")
    previous = _run_at([_result(control, _objective(ObjectiveStatus.PASS))], datetime(2026, 1, 1, tzinfo=timezone.utc))
    current = _run_at([_result(control, _objective(ObjectiveStatus.PASS))], datetime(2026, 1, 8, tzinfo=timezone.utc))

    report = render_drift_report(previous, current, compare_runs(previous, current))

    assert "## Regressed" not in report
    assert "## Improved" not in report
    assert "1 control(s) unchanged" in report


def test_drift_report_shows_new_and_removed_controls():
    kept = _control("AC-2", "AC")
    removed = _control("AC-6", "AC", "Least Privilege")
    added = _control("AC-7", "AC", "Unsuccessful Logon Attempts")

    previous = _run_at(
        [_result(kept, _objective(ObjectiveStatus.PASS)), _result(removed, _objective(ObjectiveStatus.PASS))],
        datetime(2026, 1, 1, tzinfo=timezone.utc),
    )
    current = _run_at(
        [_result(kept, _objective(ObjectiveStatus.PASS)), _result(added, _objective(ObjectiveStatus.FAIL))],
        datetime(2026, 1, 8, tzinfo=timezone.utc),
    )

    report = render_drift_report(previous, current, compare_runs(previous, current))

    assert "## New controls" in report
    assert "AC-7: Unsuccessful Logon Attempts" in report
    assert "## Removed controls" in report
    assert "AC-6: Least Privilege" in report
