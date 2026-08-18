"""Tests for ccm/schedule.py."""

import plistlib
from pathlib import Path

from ccm.schedule import build_launchd_plist


def test_build_launchd_plist_round_trips_through_plistlib():
    raw = build_launchd_plist(
        label="local.ccm.assess",
        ccm_binary=Path("/opt/project/.venv/bin/ccm"),
        output_dir=Path("/opt/project/output"),
        hour=9,
        minute=30,
    )

    plist = plistlib.loads(raw)

    assert plist["Label"] == "local.ccm.assess"
    assert plist["ProgramArguments"] == [
        "/opt/project/.venv/bin/ccm",
        "assess",
        "--output-dir",
        "/opt/project/output",
    ]
    assert plist["StartCalendarInterval"] == {"Hour": 9, "Minute": 30}
    assert plist["RunAtLoad"] is False


def test_build_launchd_plist_logs_to_output_dir():
    raw = build_launchd_plist(
        label="local.ccm.assess",
        ccm_binary=Path("/opt/project/.venv/bin/ccm"),
        output_dir=Path("/opt/project/output"),
        hour=0,
        minute=0,
    )

    plist = plistlib.loads(raw)

    assert plist["StandardOutPath"] == "/opt/project/output/ccm-assess.log"
    assert plist["StandardErrorPath"] == "/opt/project/output/ccm-assess.log"


def test_build_launchd_plist_uses_the_given_label_and_time():
    raw = build_launchd_plist(
        label="com.example.custom-label",
        ccm_binary=Path("/opt/project/.venv/bin/ccm"),
        output_dir=Path("/opt/project/output"),
        hour=23,
        minute=59,
    )

    plist = plistlib.loads(raw)

    assert plist["Label"] == "com.example.custom-label"
    assert plist["StartCalendarInterval"] == {"Hour": 23, "Minute": 59}
