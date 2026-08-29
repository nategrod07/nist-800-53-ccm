"""Tests for ccm/transport.py.

Covers the three things collectors depend on being right: that a failed
command never raises, that "needed root" is recognizable so it can become
NOT_COLLECTED instead of a false FAIL, and that SSH carries commands to a
remote host without becoming an injection vector.
"""

import subprocess

from ccm.transport import CommandResult, LocalTransport, SSHTransport


def _result(stdout="", stderr="", returncode=1, ran=True):
    return CommandResult(args=("cmd",), returncode=returncode, stdout=stdout, stderr=stderr, ran=ran)


# --- CommandResult ------------------------------------------------------


def test_permission_denied_detected_from_stderr():
    assert _result(stderr="You need administrator access to run this tool... (Failure)").permission_denied is True


def test_permission_denied_detected_case_insensitively():
    assert _result(stderr="Permission Denied").permission_denied is True


def test_permission_denied_false_for_unrelated_error():
    assert _result(stderr="no such file or directory").permission_denied is False


def test_ok_requires_both_ran_and_zero_returncode():
    assert _result(ran=True, returncode=0).ok is True
    assert _result(ran=True, returncode=1).ok is False
    assert _result(ran=False, returncode=0).ok is False


# --- LocalTransport -----------------------------------------------------


def test_local_transport_runs_a_real_command():
    outcome = LocalTransport().run(["echo", "hello"])
    assert outcome.ok is True
    assert outcome.stdout == "hello"


def test_local_transport_reports_missing_binary_without_raising():
    outcome = LocalTransport().run(["this-binary-does-not-exist-12345"])
    assert outcome.ran is False
    assert "not found" in outcome.stderr


def test_local_transport_does_not_raise_on_nonzero_exit():
    outcome = LocalTransport().run(["false"])
    assert outcome.ran is True
    assert outcome.returncode != 0


def test_local_transport_description():
    assert LocalTransport().description == "local"


# --- SSHTransport -------------------------------------------------------


def _capture_ssh_invocation(monkeypatch):
    """Record the argv SSHTransport hands to subprocess, without running ssh."""

    captured = {}

    def fake_run(args, **kwargs):
        captured["args"] = args
        return subprocess.CompletedProcess(args=args, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    return captured


def test_ssh_transport_uses_batch_mode_so_it_never_prompts_for_a_password(monkeypatch):
    captured = _capture_ssh_invocation(monkeypatch)

    SSHTransport("jdoe@10.0.0.5").run(["fdesetup", "status"])

    assert "BatchMode=yes" in captured["args"]
    assert "jdoe@10.0.0.5" in captured["args"]


def test_ssh_transport_quotes_arguments_against_remote_injection(monkeypatch):
    captured = _capture_ssh_invocation(monkeypatch)

    SSHTransport("jdoe@10.0.0.5").run(["grep", "a; rm -rf /", "/etc/passwd"])

    # The remote command is the last argument. The dangerous value must
    # arrive as a single quoted token, not as extra shell commands.
    remote_command = captured["args"][-1]
    assert remote_command == "grep 'a; rm -rf /' /etc/passwd"


def test_ssh_transport_reports_connection_failure_as_not_run(monkeypatch):
    def fake_run(args, **kwargs):
        return subprocess.CompletedProcess(
            args=args, returncode=255, stdout="", stderr="ssh: connect to host 10.0.0.5 port 22: No route to host"
        )

    monkeypatch.setattr(subprocess, "run", fake_run)

    outcome = SSHTransport("jdoe@10.0.0.5").run(["fdesetup", "status"])

    # An unreachable host means no evidence either way, so this must not
    # look like a command that ran and failed.
    assert outcome.ran is False
    assert "No route to host" in outcome.stderr


def test_ssh_transport_reports_the_remote_command_not_the_ssh_plumbing(monkeypatch):
    def fake_run(args, **kwargs):
        return subprocess.CompletedProcess(args=args, returncode=1, stdout="", stderr="denied")

    monkeypatch.setattr(subprocess, "run", fake_run)

    outcome = SSHTransport("jdoe@10.0.0.5").run(["fdesetup", "status"])

    # Evidence should name the check that was requested, not `ssh ...`.
    assert outcome.args == ("fdesetup", "status")


def test_ssh_transport_description_identifies_the_host():
    assert SSHTransport("jdoe@10.0.0.5").description == "ssh://jdoe@10.0.0.5"
