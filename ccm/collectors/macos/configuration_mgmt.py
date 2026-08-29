"""Collectors for the CM (Configuration Management) family.

Covers: CM-6 (Configuration Settings), CM-7 (Least Functionality), and
CM-7(5) (Least Functionality: Authorized Software).
"""

from __future__ import annotations

import re

from ccm.collectors._common import not_collected
from ccm.models import AssessmentObjective, ObjectiveStatus
from ccm.transport import Transport

SOFTWARE_UPDATE_DOMAIN = "/Library/Preferences/com.apple.SoftwareUpdate"

# System services worth checking for CM-7. Label -> human-readable name.
SHARING_SERVICES = {
    "com.apple.smbd": "File Sharing",
    "com.apple.screensharing": "Screen Sharing",
    "com.apple.RemoteDesktop.agent": "Remote Management (Apple Remote Desktop)",
}

# Ports expected to be listening on a typical, unmanaged personal Mac.
# This is intentionally small and meant to be tuned per machine. An
# unexpected entry here on first run is a normal finding, not a bug.
EXPECTED_PORT_ALLOWLIST: set[int] = {
    631,   # cupsd - printing
    5000,  # ControlCenter (AirPlay Receiver) on many macOS versions
    7000,  # AirPlay
}

_LISTEN_PORT_RE = re.compile(r":(\d+)\s*(?:\(LISTEN\))?\s*$")


def check_cm6(transport: Transport) -> list[AssessmentObjective]:
    """Core OS integrity protection is on, and updates apply automatically."""

    objectives = []

    sip = transport.run(["csrutil", "status"])
    if not sip.ran:
        objectives.append(not_collected("System Integrity Protection (SIP) is enabled", sip))
    else:
        enabled = "enabled" in sip.stdout.lower()
        objectives.append(
            AssessmentObjective(
                description="System Integrity Protection (SIP) is enabled",
                status=ObjectiveStatus.PASS if enabled else ObjectiveStatus.FAIL,
                evidence=sip.stdout,
            )
        )

    auto_check = transport.run(["defaults", "read", SOFTWARE_UPDATE_DOMAIN, "AutomaticCheckEnabled"])
    auto_install = transport.run(["defaults", "read", SOFTWARE_UPDATE_DOMAIN, "CriticalUpdateInstall"])
    label = "Automatic security updates are enabled"

    if not auto_check.ran or not auto_install.ran:
        objectives.append(not_collected(label, auto_check if not auto_check.ran else auto_install))
    else:
        check_on = auto_check.returncode == 0 and auto_check.stdout.strip() == "1"
        install_on = auto_install.returncode == 0 and auto_install.stdout.strip() == "1"
        objectives.append(
            AssessmentObjective(
                description=label,
                status=ObjectiveStatus.PASS if (check_on and install_on) else ObjectiveStatus.FAIL,
                evidence=(
                    f"AutomaticCheckEnabled={auto_check.stdout.strip() or 'unset'}, "
                    f"CriticalUpdateInstall={auto_install.stdout.strip() or 'unset'}"
                ),
                remediation=(
                    ""
                    if (check_on and install_on)
                    else "System Settings > General > Software Update > Automatic Updates: turn on."
                ),
            )
        )

    return objectives


def check_cm7(transport: Transport) -> list[AssessmentObjective]:
    """Unused sharing services are off, and no unexpected ports are open."""

    objectives = []

    findings = []
    ambiguous = False
    for label, name in SHARING_SERVICES.items():
        result = transport.run(["launchctl", "print", f"system/{label}"])
        combined_output = f"{result.stdout}\n{result.stderr}".lower()
        if result.ran and "could not find service" in combined_output:
            findings.append(f"{name}: disabled")
        elif result.ok:
            findings.append(f"{name}: ENABLED")
        else:
            ambiguous = True
            findings.append(f"{name}: unknown ({result.stderr or 'no output'})")

    sharing_description = "Unused sharing services (File/Screen/Remote Management) are disabled"
    if ambiguous:
        objectives.append(
            AssessmentObjective(
                description=sharing_description,
                status=ObjectiveStatus.NOT_COLLECTED,
                evidence="; ".join(findings),
            )
        )
    else:
        any_enabled = any("ENABLED" in finding for finding in findings)
        objectives.append(
            AssessmentObjective(
                description=sharing_description,
                status=ObjectiveStatus.FAIL if any_enabled else ObjectiveStatus.PASS,
                evidence="; ".join(findings),
            )
        )

    ports_description = "No listening TCP ports outside the expected allow-list"
    ports = transport.run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"])
    if not ports.ran:
        objectives.append(not_collected(ports_description, ports))
    else:
        listening_ports = _parse_listening_ports(ports.stdout)
        unexpected = sorted(listening_ports - EXPECTED_PORT_ALLOWLIST)
        objectives.append(
            AssessmentObjective(
                description=ports_description,
                status=ObjectiveStatus.PASS if not unexpected else ObjectiveStatus.FAIL,
                evidence=(
                    f"listening ports: {sorted(listening_ports) or 'none'}; unexpected: {unexpected or 'none'} "
                    "(port visibility is partial without sudo; re-run elevated for a full inventory)"
                ),
            )
        )

    return objectives


def check_cm7_5(transport: Transport) -> list[AssessmentObjective]:
    """Gatekeeper enforces that only trusted software runs."""

    result = transport.run(["spctl", "--status"])
    if not result.ran:
        return [not_collected("Gatekeeper (code-signing enforcement) is enabled", result)]

    enabled = "assessments enabled" in result.stdout.lower()
    return [
        AssessmentObjective(
            description="Gatekeeper (code-signing enforcement) is enabled",
            status=ObjectiveStatus.PASS if enabled else ObjectiveStatus.FAIL,
            evidence=result.stdout,
        )
    ]


def _parse_listening_ports(lsof_output: str) -> set[int]:
    """Extract listening port numbers from `lsof -iTCP -sTCP:LISTEN` output."""

    ports: set[int] = set()
    for line in lsof_output.splitlines()[1:]:  # skip the header row
        match = _LISTEN_PORT_RE.search(line)
        if match:
            ports.add(int(match.group(1)))
    return ports
