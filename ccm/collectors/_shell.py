"""Shared subprocess helper used by every collector.

Every collector shells out to a macOS system tool (fdesetup, dscl, pwpolicy,
etc.) rather than parsing config files directly, so this module exists to
give all of them one consistent, safe way to do that:

- Commands are always passed as an argument list, never a shell string, so
  there's no shell-injection surface even though today's call sites use
  fixed arguments.
- A non-zero exit code does NOT raise. Collectors need to tell the difference
  between "the check ran and failed" and "the check couldn't run at all"
  (e.g. missing sudo), and an exception would collapse that distinction.
- `looks_like_permission_error` gives collectors a single place to recognize
  "this needed root" so that case can be reported as NOT_COLLECTED instead of
  a false FAIL.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass

DEFAULT_TIMEOUT_SECONDS = 10.0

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
    found, timed out). That's different from running and returning a
    non-zero exit code, which is a normal, expected outcome for plenty of
    these checks.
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


def run_command(args: list[str], timeout: float = DEFAULT_TIMEOUT_SECONDS) -> CommandResult:
    """Run a command and capture its result without raising on failure."""

    try:
        completed = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return CommandResult(
            args=tuple(args),
            returncode=completed.returncode,
            stdout=completed.stdout.strip(),
            stderr=completed.stderr.strip(),
            ran=True,
        )
    except FileNotFoundError:
        return CommandResult(
            args=tuple(args),
            returncode=-1,
            stdout="",
            stderr=f"command not found: {args[0]}",
            ran=False,
        )
    except subprocess.TimeoutExpired:
        return CommandResult(
            args=tuple(args),
            returncode=-1,
            stdout="",
            stderr=f"command timed out after {timeout}s",
            ran=False,
        )
