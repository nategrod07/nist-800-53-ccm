"""JSON persistence for assessment runs.

An assessment is saved once (`ccm assess`) and can be turned into a report
later (`ccm report`) without re-running any system commands. That's how
evidence collection is supposed to work: you don't re-collect evidence just
to reformat a report, and you want a durable record of exactly what was
seen at collection time.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

from ccm.models import (
    AssessmentObjective,
    AssessmentRun,
    Control,
    ControlResult,
    ObjectiveStatus,
    PlatformImplementation,
    RunMetadata,
)


def restrict_to_owner(path: str | Path, *, is_dir: bool = False) -> None:
    """Lock a path down to the invoking user only.

    Evidence files and directories are owner-only rather than left at the
    process umask's default, since they contain a live snapshot of the
    host's security posture (open ports, admin account lists, policy gaps)
    that shouldn't be readable by every other local account.

    Under `sudo`, root owns whatever gets written, which would otherwise
    lock the original user out of their own evidence on the next
    (unprivileged) `ccm report`. SUDO_UID and SUDO_GID, set by sudo itself,
    let this hand ownership back to whoever actually ran the command.
    """

    target = Path(path)
    target.chmod(0o700 if is_dir else 0o600)

    sudo_uid = os.environ.get("SUDO_UID")
    sudo_gid = os.environ.get("SUDO_GID")
    if os.geteuid() == 0 and sudo_uid is not None and sudo_gid is not None:
        os.chown(target, int(sudo_uid), int(sudo_gid))


def save_run(run: AssessmentRun, path: str | Path) -> None:
    payload = {
        "metadata": {
            "generated_at": run.metadata.generated_at.isoformat(),
            "hostname": run.metadata.hostname,
            "os_version": run.metadata.os_version,
            "ran_as_root": run.metadata.ran_as_root,
            "target_name": run.metadata.target_name,
            "platform": run.metadata.platform,
            "transport": run.metadata.transport,
        },
        "results": [_result_to_dict(result) for result in run.results],
    }
    output_path = Path(path)
    output_path.write_text(json.dumps(payload, indent=2))
    restrict_to_owner(output_path)


def load_run(path: str | Path) -> AssessmentRun:
    payload = json.loads(Path(path).read_text())
    raw_metadata = payload["metadata"]
    # Target fields are read with defaults so evidence saved before
    # multi-target support stays loadable. Old assessments were always
    # local runs, which is exactly what these defaults describe.
    metadata = RunMetadata(
        generated_at=datetime.fromisoformat(raw_metadata["generated_at"]),
        hostname=raw_metadata["hostname"],
        os_version=raw_metadata["os_version"],
        ran_as_root=raw_metadata["ran_as_root"],
        target_name=raw_metadata.get("target_name", "localhost"),
        platform=raw_metadata.get("platform", "macos"),
        transport=raw_metadata.get("transport", "local"),
    )
    results = [_result_from_dict(entry) for entry in payload["results"]]
    return AssessmentRun(metadata=metadata, results=results)


def _result_to_dict(result: ControlResult) -> dict:
    return {
        "control": asdict(result.control),
        "objectives": [
            {
                "description": objective.description,
                "status": objective.status.value,
                "evidence": objective.evidence,
                "remediation": objective.remediation,
            }
            for objective in result.objectives
        ],
        "collected_at": result.collected_at.isoformat(),
        "remediation": result.remediation,
    }


def _result_from_dict(entry: dict) -> ControlResult:
    control_data = dict(entry["control"])
    platforms = {
        platform: PlatformImplementation(**spec)
        for platform, spec in (control_data.pop("platforms", None) or {}).items()
    }
    control = Control(**control_data, platforms=platforms)

    objectives = [
        AssessmentObjective(
            description=objective["description"],
            status=ObjectiveStatus(objective["status"]),
            evidence=objective["evidence"],
            remediation=objective.get("remediation", ""),
        )
        for objective in entry["objectives"]
    ]
    return ControlResult(
        control=control,
        objectives=objectives,
        collected_at=datetime.fromisoformat(entry["collected_at"]),
        remediation=entry.get("remediation", ""),
    )
