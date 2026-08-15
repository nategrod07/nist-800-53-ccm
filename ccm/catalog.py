"""Loads and validates the control catalog (catalog/controls.yaml).

Kept separate from ccm/engine.py so the catalog's file format and the
engine's execution logic can change independently. Swapping YAML for a
database later, for example, wouldn't need to touch how controls are run.
"""

from __future__ import annotations

from pathlib import Path

import yaml

from ccm.models import Control

REQUIRED_FIELDS = ("id", "family", "title", "description", "collector")


class CatalogError(ValueError):
    """Raised when the catalog file is missing, malformed, or inconsistent."""


def load_catalog(path: str | Path) -> list[Control]:
    """Load controls.yaml into a validated list of Control objects.

    Raises CatalogError on anything that would make the catalog unsafe to
    run against (missing fields, duplicate IDs) rather than letting a typo
    silently drop a control from the assessment.
    """

    catalog_path = Path(path)
    if not catalog_path.is_file():
        raise CatalogError(f"catalog file not found: {catalog_path}")

    raw = yaml.safe_load(catalog_path.read_text())
    if not raw or "controls" not in raw:
        raise CatalogError(f"catalog file has no top-level 'controls' list: {catalog_path}")

    controls: list[Control] = []
    seen_ids: set[str] = set()

    for index, entry in enumerate(raw["controls"]):
        missing = [field for field in REQUIRED_FIELDS if not entry.get(field)]
        if missing:
            raise CatalogError(
                f"controls[{index}] is missing required field(s): {', '.join(missing)}"
            )

        control_id = entry["id"]
        if control_id in seen_ids:
            raise CatalogError(f"duplicate control id in catalog: {control_id}")
        seen_ids.add(control_id)

        controls.append(
            Control(
                id=control_id,
                family=entry["family"],
                title=entry["title"],
                description=entry["description"].strip(),
                collector=entry["collector"],
                remediation=entry.get("remediation", "").strip(),
            )
        )

    return controls
