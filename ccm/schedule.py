"""Generates a launchd schedule for periodic `ccm assess` runs.

`ccm history` is only as useful as the cadence of runs behind it. This
module builds a correctly-configured launchd plist so that cadence can be
automatic instead of "whenever someone remembers to run it."

It only ever writes into this project's own output/ directory. Installing
the result into ~/Library/LaunchAgents and loading it into launchd is a
standing change to the user's system, so that step is left explicit and
manual rather than something this tool does on its own.
"""

from __future__ import annotations

import plistlib
from pathlib import Path

DEFAULT_LABEL = "local.ccm.assess"


def build_launchd_plist(*, label: str, ccm_binary: Path, output_dir: Path, hour: int, minute: int) -> bytes:
    """Build a launchd plist that runs `ccm assess` daily at hour:minute."""

    log_path = output_dir / "ccm-assess.log"
    plist = {
        "Label": label,
        "ProgramArguments": [str(ccm_binary), "assess", "--output-dir", str(output_dir)],
        "StartCalendarInterval": {"Hour": hour, "Minute": minute},
        "StandardOutPath": str(log_path),
        "StandardErrorPath": str(log_path),
        # Only run on the schedule, not immediately when the agent loads,
        # so `launchctl load` doesn't unexpectedly kick off a collection
        # the moment it's activated.
        "RunAtLoad": False,
    }
    return plistlib.dumps(plist)
