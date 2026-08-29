"""How a collector's commands actually get executed.

Collectors describe *what* evidence to gather ("run `sshd -T` and read
PermitRootLogin"). This module owns *where* that command runs: on this
machine, or on a remote host over SSH. Separating the two is what lets one
collector work against any reachable target.

Every transport returns the same CommandResult, and none of them raise on a
failed command. Collectors need to distinguish "the check ran and the system
failed it" from "the check could not run at all," and an exception would
collapse that distinction into a single error path.
"""

from __future__ import annotations

import shlex
import subprocess
from dataclasses import dataclass
from typing import Protocol

DEFAULT_TIMEOUT_SECONDS = 10.0
DEFAULT_SSH_CONNECT_TIMEOUT_SECONDS = 10

# ssh exits 255 for its own failures (host unreachable, auth refused,
# unknown host key) as opposed to relaying the remote command's exit code.
# That distinction matters: an unreachable host means evidence could not be
# collected, not that the target failed a control.
_SSH_ERROR_RETURNCODE = 255

_PERMISSION_ERROR_MARKERS = (
    "permission denied",
    "must be run as root",
    "you need administrator access",
    "not permitted",
    "operation not permitted",
    "requires root privileges",
)


@dataclass(frozen=True)
class CommandResult:
    """Outcome of running a system command.

    `ran` is False only when the command itself couldn't be started (not
    found, timed out, host unreachable). That's different from running and
    returning a non-zero exit code, which is a normal, expected outcome for
    plenty of these checks.
    """

    args: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str
    ran: bool

    @property
    def ok(self) -> bool:
        return self.ran and self.returncode == 0

    @property
    def permission_denied(self) -> bool:
        combined = f"{self.stdout}\n{self.stderr}".lower()
        return any(marker in combined for marker in _PERMISSION_ERROR_MARKERS)


class Transport(Protocol):
    """Runs a command somewhere and reports what happened."""

    @property
    def description(self) -> str:
        """Human-readable location, recorded in run metadata."""

    def run(self, args: list[str], timeout: float = DEFAULT_TIMEOUT_SECONDS) -> CommandResult:
        """Run a command, capturing its result without raising on failure."""


class LocalTransport:
    """Runs commands on the machine ccm itself is running on."""

    @property
    def description(self) -> str:
        return "local"

    def run(self, args: list[str], timeout: float = DEFAULT_TIMEOUT_SECONDS) -> CommandResult:
        return _run_subprocess(args, args, timeout)


class SSHTransport:
    """Runs commands on a remote host over SSH.

    Key-based authentication only. `BatchMode=yes` means ssh fails outright
    rather than prompting, so this never sits waiting on a password and
    never handles one. It also means an unknown host key is a hard failure
    instead of a trust-on-first-use prompt: connect once manually with
    `ssh <destination>` and verify the fingerprint before pointing ccm at a
    new host. That's deliberate. A tool whose job is assessing security
    posture should not be the thing that silently accepts an unverified key.
    """

    def __init__(self, destination: str, connect_timeout: int = DEFAULT_SSH_CONNECT_TIMEOUT_SECONDS) -> None:
        self._destination = destination
        self._connect_timeout = connect_timeout

    @property
    def description(self) -> str:
        return f"ssh://{self._destination}"

    def run(self, args: list[str], timeout: float = DEFAULT_TIMEOUT_SECONDS) -> CommandResult:
        # The remote side runs this through a shell, so each argument is
        # quoted individually. Today's call sites all pass fixed arguments,
        # but quoting here means a collector that ever interpolates a
        # value (a username, a path) can't turn into remote command
        # injection.
        remote_command = " ".join(shlex.quote(arg) for arg in args)
        ssh_args = [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            f"ConnectTimeout={self._connect_timeout}",
            self._destination,
            remote_command,
        ]

        result = _run_subprocess(ssh_args, args, timeout)
        if result.returncode == _SSH_ERROR_RETURNCODE:
            # ssh couldn't deliver the command at all, so there is no
            # evidence here either way.
            return CommandResult(
                args=tuple(args),
                returncode=result.returncode,
                stdout="",
                stderr=f"ssh to {self._destination} failed: {result.stderr or 'no detail'}",
                ran=False,
            )
        return result


def _run_subprocess(exec_args: list[str], reported_args: list[str], timeout: float) -> CommandResult:
    """Run exec_args, but report reported_args.

    Over SSH those differ: the process actually spawned is `ssh host ...`,
    while the command the collector asked about is the remote one. Evidence
    should name the check that was requested, not the plumbing that carried
    it.
    """

    try:
        completed = subprocess.run(exec_args, capture_output=True, text=True, timeout=timeout)
        return CommandResult(
            args=tuple(reported_args),
            returncode=completed.returncode,
            stdout=completed.stdout.strip(),
            stderr=completed.stderr.strip(),
            ran=True,
        )
    except FileNotFoundError:
        return CommandResult(
            args=tuple(reported_args),
            returncode=-1,
            stdout="",
            stderr=f"command not found: {exec_args[0]}",
            ran=False,
        )
    except subprocess.TimeoutExpired:
        return CommandResult(
            args=tuple(reported_args),
            returncode=-1,
            stdout="",
            stderr=f"command timed out after {timeout}s",
            ran=False,
        )
