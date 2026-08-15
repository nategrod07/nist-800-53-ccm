"""Tests for the permission-error detection in ccm/collectors/_shell.py.

This is worth testing directly because it's not exercised by the mocked
collector tests: it's the logic that decides whether a real failure
(observed only when actually running elevated checks without sudo) should
be reported as NOT_COLLECTED rather than a misleading FAIL.
"""

from ccm.collectors._shell import CommandResult, run_command


def _result(stdout="", stderr="", returncode=1, ran=True):
    return CommandResult(args=("cmd",), returncode=returncode, stdout=stdout, stderr=stderr, ran=ran)


def test_permission_denied_detected_from_stderr():
    result = _result(stderr="You need administrator access to run this tool... (Failure)")
    assert result.permission_denied is True


def test_permission_denied_detected_case_insensitively():
    result = _result(stderr="Permission Denied")
    assert result.permission_denied is True


def test_permission_denied_false_for_unrelated_error():
    result = _result(stderr="no such file or directory")
    assert result.permission_denied is False


def test_ok_requires_both_ran_and_zero_returncode():
    assert _result(ran=True, returncode=0).ok is True
    assert _result(ran=True, returncode=1).ok is False
    assert _result(ran=False, returncode=0).ok is False


def test_run_command_reports_missing_binary_without_raising():
    result = run_command(["this-binary-does-not-exist-12345"])
    assert result.ran is False
    assert "not found" in result.stderr
