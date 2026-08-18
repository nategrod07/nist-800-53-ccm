"""Sorting for NIST control IDs.

Shared by ccm/report.py and ccm/drift.py, which both need to display
controls in catalog order (AC-2, AC-6, AC-11) rather than the string
order Python's default sort gives you (AC-11, AC-2, AC-6, since "1" sorts
before "2" character by character).
"""

from __future__ import annotations

import re

# Matches IDs like "AC-2" or "CM-7(5)".
_CONTROL_ID_PATTERN = re.compile(r"^([A-Z]+)-(\d+)(?:\((\d+)\))?$")


def control_sort_key(control_id: str) -> tuple:
    match = _CONTROL_ID_PATTERN.match(control_id)
    if not match:
        return (control_id, 0, 0)
    family, number, enhancement = match.groups()
    return (family, int(number), int(enhancement) if enhancement else 0)
