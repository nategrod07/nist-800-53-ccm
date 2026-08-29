"""Collectors for the AU (Audit & Accountability) family.

Covers: AU-2 (Event Logging), AU-8 (Time Stamps), AU-9 (Protection of Audit
Information).
"""

from __future__ import annotations

import stat
from pathlib import Path

from ccm.collectors._common import not_collected
from ccm.models import AssessmentObjective, ObjectiveStatus
from ccm.transport import Transport

AUDIT_CONTROL_PATH = Path("/etc/security/audit_control")


def check_au2(transport: Transport) -> list[AssessmentObjective]:
    """The audit daemon is running and configured to capture logon events."""

    objectives = []

    running = transport.run(["launchctl", "list", "com.apple.auditd"])
    if running.ok:
        objectives.append(
            AssessmentObjective(
                description="The audit daemon (auditd) is running",
                status=ObjectiveStatus.PASS,
                evidence=running.stdout,
            )
        )
    else:
        # A non-zero exit here is ambiguous rather than a clean fail: auditd
        # lives in the system launchd domain, and `launchctl list` may not
        # be able to see it from an unprivileged session even when it's
        # actually running. Guessing PASS or FAIL either way would risk
        # reporting evidence that isn't real, so this stays NOT_COLLECTED.
        objectives.append(
            AssessmentObjective(
                description="The audit daemon (auditd) is running",
                status=ObjectiveStatus.NOT_COLLECTED,
                evidence=(
                    f"launchctl could not confirm auditd's status ({running.stderr or 'not found'}); "
                    "re-run as root for a reliable answer."
                ),
            )
        )

    try:
        control_text = AUDIT_CONTROL_PATH.read_text()
    except OSError as exc:
        objectives.append(
            AssessmentObjective(
                description="Audit flags cover login/logout and authentication events",
                status=ObjectiveStatus.NOT_COLLECTED,
                evidence=f"could not read {AUDIT_CONTROL_PATH}: {exc}",
            )
        )
    else:
        flags_line = next((line for line in control_text.splitlines() if line.startswith("flags:")), "")
        flags = flags_line.removeprefix("flags:").strip()
        covers_login_events = "lo" in [flag.strip() for flag in flags.split(",")] if flags else False
        objectives.append(
            AssessmentObjective(
                description="Audit flags cover login/logout and authentication events",
                status=ObjectiveStatus.PASS if covers_login_events else ObjectiveStatus.FAIL,
                evidence=flags_line or f"no 'flags:' line found in {AUDIT_CONTROL_PATH}",
            )
        )

    return objectives


def check_au8(transport: Transport) -> list[AssessmentObjective]:
    """The system clock is synchronized with a network time source."""

    description = "The system clock is synchronized with a network time source"
    result = transport.run(["systemsetup", "-getusingnetworktime"])
    if not result.ran or result.permission_denied:
        return [
            not_collected(
                description,
                result,
                remediation="Run `sudo systemsetup -getusingnetworktime` to collect this evidence.",
            )
        ]

    # Output looks like: "Network Time: On"
    enabled = result.stdout.strip().lower().endswith("on")
    return [
        AssessmentObjective(
            description=description,
            status=ObjectiveStatus.PASS if enabled else ObjectiveStatus.FAIL,
            evidence=result.stdout.strip(),
        )
    ]


def check_au9(transport: Transport) -> list[AssessmentObjective]:
    """Audit configuration is root-owned and not group/world-writable."""

    description = "Audit configuration is not writable by unprivileged users"
    try:
        info = AUDIT_CONTROL_PATH.stat()
    except OSError as exc:
        return [
            AssessmentObjective(
                description=description,
                status=ObjectiveStatus.NOT_COLLECTED,
                evidence=f"could not stat {AUDIT_CONTROL_PATH}: {exc}",
            )
        ]

    mode = stat.S_IMODE(info.st_mode)
    group_or_world_writable = bool(mode & (stat.S_IWGRP | stat.S_IWOTH))
    root_owned = info.st_uid == 0
    passed = root_owned and not group_or_world_writable

    return [
        AssessmentObjective(
            description=description,
            status=ObjectiveStatus.PASS if passed else ObjectiveStatus.FAIL,
            evidence=f"{AUDIT_CONTROL_PATH}: owner uid={info.st_uid}, mode={oct(mode)}",
        )
    ]
