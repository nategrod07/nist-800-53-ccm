"""Tests for ccm/persistence.py: the save/load round trip, and the
ownership/permission hardening in restrict_to_owner().

The sudo-chown-back behavior can't be exercised for real without an
actual root session, so os.geteuid/os.chown are mocked here. The goal is
to verify restrict_to_owner() *calls* chown correctly, not to actually
change file ownership in the test environment.
"""

import json
import stat
from datetime import datetime, timezone
from unittest.mock import patch

from ccm.models import (
    AssessmentObjective,
    AssessmentRun,
    ControlResult,
    ObjectiveStatus,
    RunMetadata,
)
from ccm.persistence import load_run, restrict_to_owner, save_run
from tests.fakes import make_control


def _sample_run() -> AssessmentRun:
    control = make_control(id_="T-1", remediation="platform-specific fix")
    objective = AssessmentObjective(description="obj", status=ObjectiveStatus.PASS, evidence="ev")
    result = ControlResult(
        control=control,
        objectives=[objective],
        collected_at=datetime.now(timezone.utc),
        remediation="platform-specific fix",
    )
    metadata = RunMetadata(
        generated_at=datetime.now(timezone.utc), hostname="test-host", os_version="macOS 0.0", ran_as_root=False
    )
    return AssessmentRun(metadata=metadata, results=[result])


def test_save_and_load_round_trip(tmp_path):
    path = tmp_path / "run.json"
    run = _sample_run()

    save_run(run, path)
    loaded = load_run(path)

    assert loaded.metadata.hostname == "test-host"
    assert loaded.results[0].control.id == "T-1"
    assert loaded.results[0].objectives[0].status == ObjectiveStatus.PASS


def test_load_run_reads_evidence_saved_before_multi_target_support(tmp_path):
    """Assessments saved by an earlier version must stay loadable.

    Evidence is meant to be durable. A run recorded months ago should not
    become unreadable because the tool later learned to assess more than
    one machine.
    """

    legacy = {
        "metadata": {
            "generated_at": "2026-01-01T12:00:00+00:00",
            "hostname": "old-macbook.local",
            "os_version": "macOS 26.3",
            "ran_as_root": False,
        },
        "results": [],
    }
    path = tmp_path / "assessment-legacy.json"
    path.write_text(json.dumps(legacy))

    run = load_run(path)

    assert run.metadata.hostname == "old-macbook.local"
    # Older runs were always local, which is what these defaults describe.
    assert run.metadata.target_name == "localhost"
    assert run.metadata.platform == "macos"
    assert run.metadata.transport == "local"


def test_save_run_restricts_file_to_owner_only(tmp_path):
    path = tmp_path / "run.json"
    save_run(_sample_run(), path)

    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_restrict_to_owner_sets_directory_mode(tmp_path):
    restrict_to_owner(tmp_path, is_dir=True)
    assert stat.S_IMODE(tmp_path.stat().st_mode) == 0o700


def test_restrict_to_owner_does_not_chown_when_not_root(tmp_path):
    path = tmp_path / "f.txt"
    path.write_text("x")

    with patch("os.geteuid", return_value=501), patch("os.chown") as mock_chown:
        restrict_to_owner(path)

    mock_chown.assert_not_called()


def test_restrict_to_owner_chowns_back_to_invoking_user_under_sudo(tmp_path, monkeypatch):
    path = tmp_path / "f.txt"
    path.write_text("x")
    monkeypatch.setenv("SUDO_UID", "501")
    monkeypatch.setenv("SUDO_GID", "20")

    with patch("os.geteuid", return_value=0), patch("os.chown") as mock_chown:
        restrict_to_owner(path)

    mock_chown.assert_called_once_with(path, 501, 20)


def test_restrict_to_owner_skips_chown_when_root_without_sudo_vars(tmp_path, monkeypatch):
    path = tmp_path / "f.txt"
    path.write_text("x")
    monkeypatch.delenv("SUDO_UID", raising=False)
    monkeypatch.delenv("SUDO_GID", raising=False)

    with patch("os.geteuid", return_value=0), patch("os.chown") as mock_chown:
        restrict_to_owner(path)

    mock_chown.assert_not_called()
