"""Renders assessment data into audit-ready Markdown.

Produces separate documents rather than one combined file. That's how
these exist as distinct artifacts in a control-assessment package:

- An SSP-style control summary: every control, its status, and the
  evidence backing that status.
- A POA&M (Plan of Action & Milestones): only the controls that didn't
  cleanly pass, with the specific failing objective and remediation guidance.
- A drift report: what changed between two runs, the piece that makes
  this a continuous monitor rather than a one-shot snapshot tool.
"""

from __future__ import annotations

from collections import Counter

from ccm.control_ids import control_sort_key
from ccm.drift import ControlDrift, DriftKind
from ccm.models import AssessmentRun, ControlResult, ControlStatus, ObjectiveStatus

_STATUS_LABEL = {
    ControlStatus.PASS: "PASS",
    ControlStatus.PARTIAL: "PARTIAL",
    ControlStatus.FAIL: "FAIL",
    ControlStatus.NOT_COLLECTED: "NOT COLLECTED",
}

_OBJECTIVE_STATUS_LABEL = {
    ObjectiveStatus.PASS: "PASS",
    ObjectiveStatus.FAIL: "FAIL",
    ObjectiveStatus.NOT_COLLECTED: "NOT COLLECTED",
}

_FAMILY_NAMES = {
    "AC": "Access Control",
    "AU": "Audit and Accountability",
    "CM": "Configuration Management",
    "IA": "Identification and Authentication",
    "SC": "System and Communications Protection",
}


def render_ssp_report(run: AssessmentRun) -> str:
    lines: list[str] = []
    lines.append("# System Security Plan: Control Assessment Summary")
    lines.append("")
    lines.extend(_metadata_lines(run))
    lines.append("")
    lines.append(
        "This report was produced by automated evidence collection against a "
        "single host. It covers a scoped subset of NIST SP 800-53 Rev. 5 "
        "controls, not the full catalog, and is a supporting artifact for a "
        "System Security Plan rather than a complete SSP on its own."
    )
    lines.append("")

    lines.append("## Summary")
    lines.append("")
    lines.extend(_summary_table(run.results))
    lines.append("")

    lines.append("## Control Detail")
    lines.append("")
    for family in sorted({result.control.family for result in run.results}):
        family_name = _FAMILY_NAMES.get(family, family)
        lines.append(f"### {family}: {family_name}")
        lines.append("")
        family_results = [r for r in run.results if r.control.family == family]
        for result in sorted(family_results, key=lambda r: control_sort_key(r.control.id)):
            lines.extend(_control_detail(result))

    return "\n".join(lines).rstrip() + "\n"


def render_poam(run: AssessmentRun) -> str:
    open_items = [result for result in run.results if result.status != ControlStatus.PASS]

    lines: list[str] = []
    lines.append("# Plan of Action & Milestones (POA&M)")
    lines.append("")
    lines.extend(_metadata_lines(run))
    lines.append("")

    if not open_items:
        lines.append("No open items. Every assessed control passed all of its objectives.")
        return "\n".join(lines).rstrip() + "\n"

    lines.append(
        "One row per non-passing objective. `Scheduled Completion` and "
        "`Resources Required` are left blank for the control owner to fill "
        "in. This tool identifies and evidences weaknesses; it doesn't "
        "decide your remediation timeline."
    )
    lines.append("")
    lines.append("| POA&M ID | Control | Status | Weakness | Remediation | Resources Required | Scheduled Completion |")
    lines.append("|---|---|---|---|---|---|---|")

    item_number = 0
    for result in sorted(open_items, key=lambda r: control_sort_key(r.control.id)):
        for objective in result.objectives:
            if objective.status == ObjectiveStatus.PASS:
                continue
            item_number += 1
            poam_id = f"POAM-{item_number:03d}"
            remediation = objective.remediation or result.remediation or "See control remediation guidance."
            lines.append(
                "| "
                + " | ".join(
                    [
                        poam_id,
                        f"{result.control.id}: {result.control.title}",
                        _OBJECTIVE_STATUS_LABEL[objective.status],
                        _escape_pipe(objective.description),
                        _escape_pipe(remediation),
                        "TBD",
                        "TBD",
                    ]
                )
                + " |"
            )

    return "\n".join(lines).rstrip() + "\n"


_DRIFT_SECTION_TITLES = {
    DriftKind.REGRESSED: "Regressed",
    DriftKind.IMPROVED: "Improved",
    DriftKind.EVIDENCE_CHANGED: "Evidence changed",
    DriftKind.NEW: "New controls",
    DriftKind.REMOVED: "Removed controls",
}

# Order controls how sections appear: what got worse matters most, so it
# leads the report instead of being buried after the good news.
_DRIFT_SECTION_ORDER = (
    DriftKind.REGRESSED,
    DriftKind.IMPROVED,
    DriftKind.EVIDENCE_CHANGED,
    DriftKind.NEW,
    DriftKind.REMOVED,
)


def render_drift_report(previous: AssessmentRun, current: AssessmentRun, drifts: list[ControlDrift]) -> str:
    lines: list[str] = []
    lines.append("# Control Drift Report")
    lines.append("")
    lines.append(
        f"**Comparing:** {previous.metadata.generated_at.strftime('%Y-%m-%d %H:%M UTC')} "
        f"to {current.metadata.generated_at.strftime('%Y-%m-%d %H:%M UTC')}  "
    )
    lines.append(f"**Host:** {current.metadata.hostname} ({current.metadata.os_version})")
    lines.append("")
    lines.append(
        "This report diffs two saved assessments control by control. A "
        "regression means something that used to be compliant no longer is; "
        "that's the difference between a one-shot scan and continuous "
        "monitoring."
    )
    lines.append("")

    lines.append("## Summary")
    lines.append("")
    lines.extend(_drift_summary_table(drifts))
    lines.append("")

    for kind in _DRIFT_SECTION_ORDER:
        section_drifts = [d for d in drifts if d.kind == kind]
        if not section_drifts:
            continue
        lines.append(f"## {_DRIFT_SECTION_TITLES[kind]}")
        lines.append("")
        lines.append("| Control | Previous | Current |")
        lines.append("|---|---|---|")
        for drift in sorted(section_drifts, key=lambda d: control_sort_key(d.control_id)):
            lines.append(
                f"| {drift.control_id}: {drift.title} "
                f"| {_status_or_placeholder(drift.previous_status)} "
                f"| {_status_or_placeholder(drift.current_status)} |"
            )
        lines.append("")

    unchanged_count = sum(1 for d in drifts if d.kind == DriftKind.UNCHANGED)
    lines.append(
        f"{unchanged_count} control(s) unchanged between the two runs; see the summary table above."
    )

    return "\n".join(lines).rstrip() + "\n"


def _drift_summary_table(drifts: list[ControlDrift]) -> list[str]:
    counts = Counter(drift.kind for drift in drifts)
    lines = [
        "| Change | Count |",
        "|---|---|",
    ]
    for kind in (*_DRIFT_SECTION_ORDER, DriftKind.UNCHANGED):
        label = _DRIFT_SECTION_TITLES.get(kind, "Unchanged")
        lines.append(f"| {label} | {counts.get(kind, 0)} |")
    lines.append(f"| **Total** | **{len(drifts)}** |")
    return lines


def _status_or_placeholder(status: ControlStatus | None) -> str:
    return _STATUS_LABEL[status] if status is not None else "n/a"


def _metadata_lines(run: AssessmentRun) -> list[str]:
    return [
        f"**Generated:** {run.metadata.generated_at.strftime('%Y-%m-%d %H:%M UTC')}  ",
        f"**Target:** {run.metadata.target_name} (reached via {run.metadata.transport})  ",
        f"**Host:** {run.metadata.hostname} ({run.metadata.os_version})  ",
        f"**Collected with elevated privileges:** {'yes' if run.metadata.ran_as_root else 'no'}",
    ]


def _summary_table(results: list[ControlResult]) -> list[str]:
    counts = Counter(result.status for result in results)
    lines = [
        "| Status | Count |",
        "|---|---|",
    ]
    for status in (ControlStatus.PASS, ControlStatus.PARTIAL, ControlStatus.FAIL, ControlStatus.NOT_COLLECTED):
        lines.append(f"| {_STATUS_LABEL[status]} | {counts.get(status, 0)} |")
    lines.append(f"| **Total** | **{len(results)}** |")
    return lines


def _control_detail(result: ControlResult) -> list[str]:
    lines = [
        f"#### {result.control.id}: {result.control.title} ({_STATUS_LABEL[result.status]})",
        "",
        result.control.description.strip(),
        "",
        "| Objective | Status | Evidence |",
        "|---|---|---|",
    ]
    for objective in result.objectives:
        status_text = _OBJECTIVE_STATUS_LABEL[objective.status]
        lines.append(
            f"| {_escape_pipe(objective.description)} | {status_text} | {_escape_pipe(objective.evidence)} |"
        )
    lines.append("")
    return lines


def _escape_pipe(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")
