"""Tests for ccm/catalog.py."""

import pytest

from ccm.catalog import CatalogError, load_catalog

VALID_YAML = """
controls:
  - id: AC-2
    family: AC
    title: Account Management
    description: Test description.
    collector: ccm.collectors.access_control.check_ac2
"""

DUPLICATE_ID_YAML = """
controls:
  - id: AC-2
    family: AC
    title: Account Management
    description: Test description.
    collector: ccm.collectors.access_control.check_ac2
  - id: AC-2
    family: AC
    title: Duplicate entry
    description: Test description.
    collector: ccm.collectors.access_control.check_ac2
"""

MISSING_FIELD_YAML = """
controls:
  - id: AC-2
    family: AC
    title: Missing a description field
    collector: ccm.collectors.access_control.check_ac2
"""


def test_load_catalog_parses_valid_yaml(tmp_path):
    path = tmp_path / "controls.yaml"
    path.write_text(VALID_YAML)

    controls = load_catalog(path)

    assert len(controls) == 1
    assert controls[0].id == "AC-2"
    assert controls[0].collector == "ccm.collectors.access_control.check_ac2"


def test_load_catalog_missing_file_raises():
    with pytest.raises(CatalogError):
        load_catalog("/nonexistent/controls.yaml")


def test_load_catalog_rejects_missing_field(tmp_path):
    path = tmp_path / "controls.yaml"
    path.write_text(MISSING_FIELD_YAML)

    with pytest.raises(CatalogError):
        load_catalog(path)


def test_load_catalog_rejects_duplicate_ids(tmp_path):
    path = tmp_path / "controls.yaml"
    path.write_text(DUPLICATE_ID_YAML)

    with pytest.raises(CatalogError):
        load_catalog(path)
