"""Collectors for the SC (System & Communications Protection) family.

Covers: SC-7 (Boundary Protection), SC-28 (Protection of Information at Rest).
"""

from __future__ import annotations

from ccm.collectors._common import not_collected
from ccm.models import AssessmentObjective, ObjectiveStatus
from ccm.transport import Transport

APPLICATION_FIREWALL_BIN = "/usr/libexec/ApplicationFirewall/socketfilterfw"


def check_sc7(transport: Transport) -> list[AssessmentObjective]:
    """The application firewall is on, in stealth mode."""

    objectives = []

    state = transport.run([APPLICATION_FIREWALL_BIN, "--getglobalstate"])
    if not state.ran:
        objectives.append(not_collected("The application firewall is enabled", state))
    else:
        enabled = "enabled" in state.stdout.lower()
        objectives.append(
            AssessmentObjective(
                description="The application firewall is enabled",
                status=ObjectiveStatus.PASS if enabled else ObjectiveStatus.FAIL,
                evidence=state.stdout,
            )
        )

    stealth = transport.run([APPLICATION_FIREWALL_BIN, "--getstealthmode"])
    if not stealth.ran:
        objectives.append(not_collected("Stealth mode is enabled", stealth))
    else:
        enabled = "enabled" in stealth.stdout.lower()
        objectives.append(
            AssessmentObjective(
                description="Stealth mode is enabled",
                status=ObjectiveStatus.PASS if enabled else ObjectiveStatus.FAIL,
                evidence=stealth.stdout,
                remediation=(
                    ""
                    if enabled
                    else 'System Settings > Network > Firewall > Options > "Enable stealth mode".'
                ),
            )
        )

    return objectives


def check_sc28(transport: Transport) -> list[AssessmentObjective]:
    """FileVault full-disk encryption is on."""

    result = transport.run(["fdesetup", "status"])
    if not result.ran:
        return [not_collected("FileVault full-disk encryption is enabled", result)]

    enabled = result.stdout.strip().lower().startswith("filevault is on")
    return [
        AssessmentObjective(
            description="FileVault full-disk encryption is enabled",
            status=ObjectiveStatus.PASS if enabled else ObjectiveStatus.FAIL,
            evidence=result.stdout,
        )
    ]
