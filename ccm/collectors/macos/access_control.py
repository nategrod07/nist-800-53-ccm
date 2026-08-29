"""Collectors for the AC (Access Control) family.

Covers: AC-2 (Account Management), AC-6 (Least Privilege), AC-7
(Unsuccessful Logon Attempts), AC-11 (Session Lock), AC-17 (Remote Access).
"""

from __future__ import annotations

from ccm.collectors._common import not_collected
from ccm.collectors.macos._pwpolicy import extract_policy_int, get_account_policies_text
from ccm.models import AssessmentObjective, ObjectiveStatus
from ccm.transport import Transport

ADMIN_GROUP_THRESHOLD = 5
SESSION_LOCK_DELAY_THRESHOLD_SECONDS = 300


def check_ac2(transport: Transport) -> list[AssessmentObjective]:
    """Guest account disabled, and no user configured for automatic login."""

    objectives = []

    guest = transport.run(["defaults", "read", "/Library/Preferences/com.apple.loginwindow", "GuestEnabled"])
    if not guest.ran:
        objectives.append(not_collected("The Guest account is disabled", guest))
    elif guest.returncode != 0:
        # Key absent means it was never set, which is macOS's disabled default.
        objectives.append(
            AssessmentObjective(
                description="The Guest account is disabled",
                status=ObjectiveStatus.PASS,
                evidence="GuestEnabled key not set; macOS defaults to disabled.",
            )
        )
    else:
        enabled = guest.stdout.strip() == "1"
        objectives.append(
            AssessmentObjective(
                description="The Guest account is disabled",
                status=ObjectiveStatus.FAIL if enabled else ObjectiveStatus.PASS,
                evidence=f"GuestEnabled = {guest.stdout.strip()!r}",
            )
        )

    autologin = transport.run(["defaults", "read", "/Library/Preferences/com.apple.loginwindow", "autoLoginUser"])
    if not autologin.ran:
        objectives.append(not_collected("No account is configured for automatic login", autologin))
    elif autologin.returncode != 0:
        objectives.append(
            AssessmentObjective(
                description="No account is configured for automatic login",
                status=ObjectiveStatus.PASS,
                evidence="autoLoginUser key not set.",
            )
        )
    else:
        objectives.append(
            AssessmentObjective(
                description="No account is configured for automatic login",
                status=ObjectiveStatus.FAIL,
                evidence=f"autoLoginUser = {autologin.stdout.strip()!r}",
            )
        )

    return objectives


def check_ac6(transport: Transport) -> list[AssessmentObjective]:
    """Administrator (root-equivalent) group membership stays small."""

    result = transport.run(["dscl", ".", "-read", "/Groups/admin", "GroupMembership"])
    if not result.ok:
        return [not_collected(f"The admin group has no more than {ADMIN_GROUP_THRESHOLD} members", result)]

    # dscl prints a single line: "GroupMembership: user1 user2 user3"
    _, _, members_str = result.stdout.partition(":")
    members = members_str.split()

    return [
        AssessmentObjective(
            description=f"The admin group has no more than {ADMIN_GROUP_THRESHOLD} members",
            status=ObjectiveStatus.PASS if len(members) <= ADMIN_GROUP_THRESHOLD else ObjectiveStatus.FAIL,
            evidence=f"admin group members ({len(members)}): {', '.join(members) or '(none)'}",
        )
    ]


def check_ac7(transport: Transport) -> list[AssessmentObjective]:
    """A maximum-failed-attempts lockout policy is configured."""

    result = get_account_policies_text(transport)
    if not result.ran or result.permission_denied:
        return [not_collected("A maximum failed-login-attempts policy is configured", result)]

    max_attempts = extract_policy_int(result.stdout, "policyAttributeMaximumFailedAuthentications")
    if max_attempts is None:
        return [
            AssessmentObjective(
                description="A maximum failed-login-attempts policy is configured",
                status=ObjectiveStatus.FAIL,
                evidence=(
                    "No policyAttributeMaximumFailedAuthentications found; no "
                    "lockout threshold is set. This is the expected out-of-the-box "
                    "state on a Mac that isn't managed by MDM."
                ),
            )
        ]

    return [
        AssessmentObjective(
            description="A maximum failed-login-attempts policy is configured",
            status=ObjectiveStatus.PASS,
            evidence=f"policyAttributeMaximumFailedAuthentications = {max_attempts}",
        )
    ]


def check_ac11(transport: Transport) -> list[AssessmentObjective]:
    """The screen locks and requires a password promptly when idle."""

    objectives = []

    ask = transport.run(["defaults", "-currentHost", "read", "com.apple.screensaver", "askForPassword"])
    if not ask.ran:
        objectives.append(not_collected("Resuming the session requires a password", ask))
    elif ask.returncode != 0:
        objectives.append(
            AssessmentObjective(
                description="Resuming the session requires a password",
                status=ObjectiveStatus.FAIL,
                evidence="askForPassword is not set, which defaults to off.",
            )
        )
    else:
        required = ask.stdout.strip() == "1"
        objectives.append(
            AssessmentObjective(
                description="Resuming the session requires a password",
                status=ObjectiveStatus.PASS if required else ObjectiveStatus.FAIL,
                evidence=f"askForPassword = {ask.stdout.strip()!r}",
            )
        )

    label = f"The password prompt delay is {SESSION_LOCK_DELAY_THRESHOLD_SECONDS}s or less"
    delay = transport.run(["defaults", "-currentHost", "read", "com.apple.screensaver", "askForPasswordDelay"])
    if not delay.ran:
        objectives.append(not_collected(label, delay))
    elif delay.returncode != 0:
        objectives.append(
            AssessmentObjective(
                description=label,
                status=ObjectiveStatus.PASS,
                evidence="askForPasswordDelay is not set, which defaults to 0 (immediate).",
            )
        )
    else:
        try:
            seconds = float(delay.stdout.strip())
        except ValueError:
            objectives.append(not_collected(label, delay))
        else:
            objectives.append(
                AssessmentObjective(
                    description=label,
                    status=ObjectiveStatus.PASS if seconds <= SESSION_LOCK_DELAY_THRESHOLD_SECONDS else ObjectiveStatus.FAIL,
                    evidence=f"askForPasswordDelay = {seconds}s",
                )
            )

    return objectives


def check_ac17(transport: Transport) -> list[AssessmentObjective]:
    """Remote Login (SSH) is off unless explicitly justified."""

    description = "Remote Login (SSH) is off, or explicitly justified if on"
    result = transport.run(["systemsetup", "-getremotelogin"])
    if not result.ran or result.permission_denied:
        return [
            not_collected(
                description,
                result,
                remediation="Run `sudo systemsetup -getremotelogin` to collect this evidence.",
            )
        ]

    # Output looks like: "Remote Login: On" / "Remote Login: Off"
    enabled = result.stdout.strip().lower().endswith("on")
    return [
        AssessmentObjective(
            description=description,
            status=ObjectiveStatus.FAIL if enabled else ObjectiveStatus.PASS,
            evidence=result.stdout.strip(),
        )
    ]
