"""Collectors for the IA (Identification & Authentication) family.

Covers: IA-2 (Identification and Authentication), IA-5 (Authenticator
Management), IA-11 (Re-authentication).
"""

from __future__ import annotations

import re

from ccm.collectors.macos._pwpolicy import extract_policy_int, get_account_policies_text
from ccm.models import AssessmentObjective, ObjectiveStatus
from ccm.transport import Transport

# Names that suggest an account is generic/shared rather than owned by one
# person. Not exhaustive: tune this list for your environment.
GENERIC_ACCOUNT_NAMES = {"admin", "administrator", "test", "shared", "guest", "user", "demo"}

# dscl lists every account, including macOS's own service accounts (_www,
# _spotlight, etc.) which all sit below UID 500. Only UIDs at or above this
# ceiling represent real human-owned accounts.
HUMAN_ACCOUNT_UID_FLOOR = 500

RECOMMENDED_MIN_PASSWORD_LENGTH = 8


def check_ia2(transport: Transport) -> list[AssessmentObjective]:
    """Every local human account has a unique, non-generic name."""

    description = "No generic/shared account names are in use"
    result = transport.run(["dscl", ".", "-list", "/Users", "UniqueID"])
    if not result.ran:
        return [
            AssessmentObjective(
                description=description,
                status=ObjectiveStatus.NOT_COLLECTED,
                evidence=result.stderr or "dscl could not be run",
            )
        ]

    human_accounts = []
    for line in result.stdout.splitlines():
        parts = line.split()
        if len(parts) != 2:
            continue
        name, uid_str = parts
        try:
            uid = int(uid_str)
        except ValueError:
            continue
        if uid >= HUMAN_ACCOUNT_UID_FLOOR:
            human_accounts.append(name)

    flagged = [name for name in human_accounts if name.lower() in GENERIC_ACCOUNT_NAMES]
    return [
        AssessmentObjective(
            description=description,
            status=ObjectiveStatus.FAIL if flagged else ObjectiveStatus.PASS,
            evidence=f"human accounts (UID>={HUMAN_ACCOUNT_UID_FLOOR}): {human_accounts}; flagged: {flagged or 'none'}",
        )
    ]


def check_ia5(transport: Transport) -> list[AssessmentObjective]:
    """A minimum password length policy is configured and strong enough."""

    description = "A minimum password length policy is configured"
    result = get_account_policies_text(transport)
    if not result.ran or result.permission_denied:
        return [
            AssessmentObjective(
                description=description,
                status=ObjectiveStatus.NOT_COLLECTED,
                evidence=result.stderr or "pwpolicy could not be run",
            )
        ]

    min_length = extract_policy_int(result.stdout, "policyAttributeMinimumLength")
    if min_length is None:
        return [
            AssessmentObjective(
                description=description,
                status=ObjectiveStatus.FAIL,
                evidence=(
                    "No policyAttributeMinimumLength found; no password policy is "
                    "set. Expected out-of-the-box state on a Mac not managed by MDM."
                ),
            )
        ]

    return [
        AssessmentObjective(
            description=description,
            status=ObjectiveStatus.PASS if min_length >= RECOMMENDED_MIN_PASSWORD_LENGTH else ObjectiveStatus.FAIL,
            evidence=f"policyAttributeMinimumLength = {min_length} (recommended >= {RECOMMENDED_MIN_PASSWORD_LENGTH})",
        )
    ]


def check_ia11(transport: Transport) -> list[AssessmentObjective]:
    """Re-authentication uses a second factor where the host can prove it.

    This control can never show a clean PASS from automation alone: the
    second objective below is always NOT_COLLECTED, because true MFA
    *enforcement* for local macOS login depends on an MDM or directory
    policy this project has no visibility into. That's an intentional
    modeling choice, not a bug. See the README for more on why.
    """

    objectives = []

    # `bioutil -r` exits 1 even on success on some macOS versions, so
    # presence of output (not returncode) is what matters here.
    biometric = transport.run(["bioutil", "-r"])
    if not biometric.ran:
        objectives.append(
            AssessmentObjective(
                description="A biometric second factor (Touch ID) is enrolled",
                status=ObjectiveStatus.NOT_COLLECTED,
                evidence="bioutil is unavailable on this Mac (no Touch ID hardware, or the tool isn't present).",
            )
        )
    else:
        objectives.append(
            AssessmentObjective(
                description="A biometric second factor (Touch ID) is enrolled",
                status=ObjectiveStatus.PASS if _touch_id_enrolled(biometric.stdout) else ObjectiveStatus.FAIL,
                evidence=biometric.stdout or "no output from bioutil",
            )
        )

    objectives.append(
        AssessmentObjective(
            description="MFA enforcement policy is documented (organizational/MDM evidence)",
            status=ObjectiveStatus.NOT_COLLECTED,
            evidence="Not verifiable from this host; requires MDM or directory-service policy evidence.",
            remediation="Attach the organization's MDM- or directory-enforced MFA policy as manual evidence for this control.",
        )
    )

    return objectives


def _touch_id_enrolled(bioutil_stdout: str) -> bool:
    """True if bioutil's output indicates Touch ID is set up for unlock.

    Handles both output formats seen across macOS versions: modern macOS
    reports "Biometrics for unlock: 1"; older versions report a fingerprint
    count like "2 fingerprint(s) registered".
    """

    if re.search(r"biometrics for unlock:\s*1", bioutil_stdout, re.IGNORECASE):
        return True
    match = re.search(r"(\d+)\s+fingerprints?", bioutil_stdout, re.IGNORECASE)
    return bool(match and int(match.group(1)) > 0)
