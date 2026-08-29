"""Helpers shared by collectors on every platform.

Only genuinely platform-neutral logic belongs here. Anything that knows
about a specific system's tools lives under that platform's package
(ccm/collectors/macos/, ccm/collectors/linux/).
"""

from __future__ import annotations

from ccm.models import AssessmentObjective, ObjectiveStatus
from ccm.transport import CommandResult


def not_collected(description: str, result: CommandResult, remediation: str = "") -> AssessmentObjective:
    """Turn a failed CommandResult into a NOT_COLLECTED objective.

    Centralized so every collector explains *why* evidence is missing the
    same way, and so "this needed root" never gets misreported as a
    control the system failed.
    """

    if not result.ran:
        reason = result.stderr or "command could not be run"
    elif result.permission_denied:
        reason = f"requires elevated privileges, re-run with sudo ({' '.join(result.args)})"
    else:
        reason = result.stderr or f"unexpected exit code {result.returncode}"

    return AssessmentObjective(
        description=description,
        status=ObjectiveStatus.NOT_COLLECTED,
        evidence=reason,
        remediation=remediation,
    )
