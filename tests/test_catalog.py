"""Tests for ccm/catalog.py."""

import pytest

from ccm.catalog import CatalogError, load_catalog
from ccm.target import LINUX, MACOS

VALID_YAML = """
controls:
  - id: AC-2
    family: AC
    title: Account Management
    description: Test description.
    platforms:
      macos:
        collector: ccm.collectors.macos.access_control.check_ac2
        remediation: Turn the thing off in System Settings.
      linux:
        collector: ccm.collectors.linux.access_control.check_ac2
        remediation: Edit /etc/gdm3/custom.conf.
"""

MACOS_ONLY_YAML = """
controls:
  - id: AC-2
    family: AC
    title: Account Management
    description: Test description.
    platforms:
      macos:
        collector: ccm.collectors.macos.access_control.check_ac2
"""

DUPLICATE_ID_YAML = """
controls:
  - id: AC-2
    family: AC
    title: Account Management
    description: Test description.
    platforms:
      macos:
        collector: ccm.collectors.macos.access_control.check_ac2
  - id: AC-2
    family: AC
    title: Duplicate entry
    description: Test description.
    platforms:
      macos:
        collector: ccm.collectors.macos.access_control.check_ac2
"""

MISSING_FIELD_YAML = """
controls:
  - id: AC-2
    family: AC
    title: Missing a description field
    platforms:
      macos:
        collector: ccm.collectors.macos.access_control.check_ac2
"""

UNKNOWN_PLATFORM_YAML = """
controls:
  - id: AC-2
    family: AC
    title: Account Management
    description: Test description.
    platforms:
      solaris:
        collector: ccm.collectors.solaris.access_control.check_ac2
"""

MISSING_COLLECTOR_YAML = """
controls:
  - id: AC-2
    family: AC
    title: Account Management
    description: Test description.
    platforms:
      macos:
        remediation: A fix with nothing to check it.
"""


def _write(tmp_path, contents):
    path = tmp_path / "controls.yaml"
    path.write_text(contents)
    return path


def test_load_catalog_parses_valid_yaml(tmp_path):
    controls = load_catalog(_write(tmp_path, VALID_YAML))

    assert len(controls) == 1
    control = controls[0]
    assert control.id == "AC-2"
    assert set(control.platforms) == {MACOS, LINUX}
    assert control.implementation_for(MACOS).collector == "ccm.collectors.macos.access_control.check_ac2"
    assert control.implementation_for(LINUX).remediation == "Edit /etc/gdm3/custom.conf."


def test_control_reports_no_implementation_for_an_unsupported_platform(tmp_path):
    controls = load_catalog(_write(tmp_path, MACOS_ONLY_YAML))

    # A platform the control doesn't cover returns None, which the engine
    # turns into NOT_COLLECTED rather than skipping the control.
    assert controls[0].implementation_for(LINUX) is None


def test_load_catalog_defaults_missing_remediation_to_empty(tmp_path):
    controls = load_catalog(_write(tmp_path, MACOS_ONLY_YAML))

    assert controls[0].implementation_for(MACOS).remediation == ""


def test_load_catalog_missing_file_raises():
    with pytest.raises(CatalogError):
        load_catalog("/nonexistent/controls.yaml")


def test_load_catalog_rejects_missing_field(tmp_path):
    with pytest.raises(CatalogError, match="description"):
        load_catalog(_write(tmp_path, MISSING_FIELD_YAML))


def test_load_catalog_rejects_duplicate_ids(tmp_path):
    with pytest.raises(CatalogError, match="duplicate"):
        load_catalog(_write(tmp_path, DUPLICATE_ID_YAML))


def test_load_catalog_rejects_unknown_platform(tmp_path):
    # A typo'd platform name would otherwise mean a control silently never
    # runs anywhere, which looks like coverage that doesn't exist.
    with pytest.raises(CatalogError, match="solaris"):
        load_catalog(_write(tmp_path, UNKNOWN_PLATFORM_YAML))


def test_load_catalog_rejects_platform_without_a_collector(tmp_path):
    with pytest.raises(CatalogError, match="collector"):
        load_catalog(_write(tmp_path, MISSING_COLLECTOR_YAML))
