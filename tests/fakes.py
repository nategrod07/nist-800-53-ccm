"""Test doubles shared across the collector tests.

Collectors take a Transport, so tests hand them a fake one instead of
patching module internals. That keeps every collector test honest about
the seam it's exercising: the collector's parsing logic, never the real
machine's configuration.
"""

from __future__ import annotations

from typing import Callable, Optional, Union

from ccm.models import Control, PlatformImplementation
from ccm.target import MACOS, Target
from ccm.transport import DEFAULT_TIMEOUT_SECONDS, CommandResult


def result(stdout: str = "", stderr: str = "", returncode: int = 0, ran: bool = True, args=("cmd",)) -> CommandResult:
    """Build a CommandResult without spelling out every field."""

    return CommandResult(args=tuple(args), returncode=returncode, stdout=stdout, stderr=stderr, ran=ran)


class FakeTransport:
    """A Transport that replays canned results instead of running anything.

    `responder` is either a single CommandResult (returned for every
    command) or a callable taking the argument list, for collectors that
    run several commands and need a different answer for each.
    """

    def __init__(self, responder: Union[CommandResult, Callable[[list], CommandResult]]) -> None:
        self._responder = responder
        self.calls: list[list[str]] = []

    @property
    def description(self) -> str:
        return "fake"

    def run(self, args: list[str], timeout: float = DEFAULT_TIMEOUT_SECONDS) -> CommandResult:
        self.calls.append(list(args))
        if callable(self._responder):
            return self._responder(args)
        return self._responder


def make_control(
    id_: str = "T-1",
    family: str = "T",
    title: str = "Test Control",
    description: str = "A control used only in tests.",
    collector: str = "tests.does_not_matter.unused",
    remediation: str = "",
    platforms: Optional[dict] = None,
) -> Control:
    """Build a Control without spelling out the platforms block every time.

    Defaults to a macOS-only control, which is what most tests care about.
    Pass `platforms` explicitly to test multi-platform or missing-platform
    behavior.
    """

    if platforms is None:
        platforms = {MACOS: PlatformImplementation(collector=collector, remediation=remediation)}
    return Control(id=id_, family=family, title=title, description=description, platforms=platforms)


def make_target(platform: str = MACOS, transport=None, name: str = "test-target") -> Target:
    return Target(name=name, platform=platform, transport=transport or FakeTransport(result()))
