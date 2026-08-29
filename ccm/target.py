"""What is being assessed, and how ccm reaches it.

A Target pairs a platform (which collectors apply) with a transport (how
their commands get there). Everything downstream of this, the engine, the
reports, the drift history, works the same whether the target is this
laptop or a server three networks away.

Host facts are probed *through the transport* rather than read from the
local machine. Getting this wrong is a subtle way to produce evidence that
names the wrong system: an SSH run that reports the auditor's laptop
hostname is worse than useless in an audit package.
"""

from __future__ import annotations

from dataclasses import dataclass

from ccm.transport import Transport

MACOS = "macos"
LINUX = "linux"
SUPPORTED_PLATFORMS = (MACOS, LINUX)

LOCAL_TARGET_NAME = "localhost"

# `uname -s` output mapped to the platform names used in the catalog.
_UNAME_TO_PLATFORM = {
    "darwin": MACOS,
    "linux": LINUX,
}


@dataclass(frozen=True)
class Target:
    """A system to assess: what it is, and how to reach it."""

    name: str
    platform: str
    transport: Transport


@dataclass(frozen=True)
class HostFacts:
    """Identity of the assessed system, gathered from the system itself."""

    hostname: str
    os_version: str
    is_root: bool


class PlatformDetectionError(RuntimeError):
    """Raised when a target's platform can't be determined."""


def detect_platform(transport: Transport) -> str:
    """Ask the target what it is, via `uname -s`."""

    result = transport.run(["uname", "-s"])
    if not result.ok:
        raise PlatformDetectionError(
            f"could not run `uname -s` on the target: {result.stderr or 'no output'}"
        )

    platform = _UNAME_TO_PLATFORM.get(result.stdout.strip().lower())
    if platform is None:
        raise PlatformDetectionError(
            f"unsupported platform {result.stdout.strip()!r}; "
            f"ccm supports {', '.join(SUPPORTED_PLATFORMS)}"
        )
    return platform


def probe_host_facts(target: Target) -> HostFacts:
    """Gather the target's identity through its own transport."""

    hostname = target.transport.run(["uname", "-n"]).stdout.strip() or target.name
    is_root = target.transport.run(["id", "-u"]).stdout.strip() == "0"

    if target.platform == MACOS:
        version = target.transport.run(["sw_vers", "-productVersion"]).stdout.strip()
        os_version = f"macOS {version}" if version else "macOS (version unknown)"
    else:
        os_version = _linux_os_version(target)

    return HostFacts(hostname=hostname, os_version=os_version, is_root=is_root)


def _linux_os_version(target: Target) -> str:
    """Read PRETTY_NAME out of /etc/os-release.

    Parsed here rather than with a shell one-liner so the same code path
    works locally and over SSH without depending on remote shell quoting.
    """

    result = target.transport.run(["cat", "/etc/os-release"])
    if result.ok:
        for line in result.stdout.splitlines():
            if line.startswith("PRETTY_NAME="):
                return line.partition("=")[2].strip().strip('"')

    # Fall back to the kernel string, which any Linux will answer.
    fallback = target.transport.run(["uname", "-sr"]).stdout.strip()
    return fallback or "Linux (version unknown)"
