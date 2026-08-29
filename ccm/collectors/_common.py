"""Helpers shared across collector modules.

Two things live here specifically because more than one control needs them:
- `not_collected` standardizes how a failed command becomes a NOT_COLLECTED
  objective, so every collector explains *why* evidence is missing the same
  way.
- `get_account_policies_text` / `extract_policy_int` wrap `pwpolicy`, which
  both AC-7 (lockout threshold) and IA-5 (password length) read from. They
  share the same underlying policy document, so the fetch-and-parse logic
  is written once instead of duplicated in both control families.
"""

from __future__ import annotations

import re

from ccm.models import AssessmentObjective, ObjectiveStatus
from ccm.transport import CommandResult, Transport


def not_collected(description: str, result: CommandResult, remediation: str = "") -> AssessmentObjective:
    """Turn a failed CommandResult into a NOT_COLLECTED objective."""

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


def get_account_policies_text(transport: Transport) -> CommandResult:
    """Fetch the system's global account password policy via pwpolicy.

    On a Mac with no MDM-issued policy, which is the common case for a
    personal machine, this still runs successfully and simply has none of
    the expected policy keys in it. Callers should treat "ran but key
    absent" as an actual FAIL, not a collection failure.
    """

    return transport.run(["pwpolicy", "-getaccountpolicies"])


def extract_policy_int(policy_text: str, key: str) -> int | None:
    """Pull an integer value out of pwpolicy's XML plist output by key.

    A full plist parse would be more rigorous, but pwpolicy's output isn't
    always a clean standalone plist (it can prefix human-readable text
    before the XML), so a targeted regex is more robust here than handing
    the whole blob to plistlib.
    """

    match = re.search(rf"<key>{re.escape(key)}</key>\s*<integer>(\d+)</integer>", policy_text)
    return int(match.group(1)) if match else None
