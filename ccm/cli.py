"""Command-line entry point for `ccm`.

Four subcommands, kept separate on purpose:
- `assess` shells out to the system and collects fresh evidence.
- `report` turns a saved assessment into Markdown, only re-collecting
  evidence if no saved run was given to work from. That matches how
  evidence collection actually works: you don't want report formatting to
  require re-running (possibly privileged) system checks.
- `history` compares the two most recent saved assessments and reports
  what changed. This is the piece that makes the tool continuous rather
  than a one-off snapshot: `assess` alone never looks backward.
- `schedule` generates a launchd plist so `assess` can run on a cadence
  instead of whenever someone remembers to trigger it. It only ever
  writes into output/; installing the result into launchd is left as a
  manual step (see ccm/schedule.py for why).
"""

from __future__ import annotations

import argparse
import os
import platform
import socket
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from ccm.catalog import CatalogError, load_catalog
from ccm.drift import ControlDrift, DriftKind, compare_runs
from ccm.engine import AssessmentEngine
from ccm.models import AssessmentRun, ControlStatus, RunMetadata
from ccm.persistence import load_run, restrict_to_owner, save_run
from ccm.report import render_drift_report, render_poam, render_ssp_report
from ccm.schedule import DEFAULT_LABEL, build_launchd_plist
from ccm.transport import LocalTransport

DEFAULT_CATALOG_PATH = Path(__file__).resolve().parent.parent / "catalog" / "controls.yaml"
DEFAULT_OUTPUT_DIR = Path(__file__).resolve().parent.parent / "output"


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "assess":
        return _run_assess(args)
    if args.command == "report":
        return _run_report(args)
    if args.command == "history":
        return _run_history(args)
    if args.command == "schedule":
        return _run_schedule(args)

    parser.print_help()
    return 1


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ccm", description="NIST 800-53 continuous control monitor for macOS.")
    subparsers = parser.add_subparsers(dest="command")

    assess_parser = subparsers.add_parser("assess", help="Collect fresh evidence and save the results.")
    assess_parser.add_argument(
        "--catalog", type=Path, default=DEFAULT_CATALOG_PATH, help="Path to the control catalog YAML file."
    )
    assess_parser.add_argument(
        "--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR, help="Directory to write the assessment JSON to."
    )

    report_parser = subparsers.add_parser("report", help="Generate SSP and POA&M Markdown from an assessment.")
    report_parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="A saved assessment JSON file (from `ccm assess`). If omitted, a fresh assessment is run.",
    )
    report_parser.add_argument(
        "--catalog",
        type=Path,
        default=DEFAULT_CATALOG_PATH,
        help="Path to the control catalog YAML file (used only when --input is omitted).",
    )
    report_parser.add_argument(
        "--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR, help="Directory to write the Markdown reports to."
    )

    history_parser = subparsers.add_parser(
        "history", help="Compare the two most recent saved assessments and report what changed."
    )
    history_parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help="Directory containing saved assessment JSON files, and where the drift report is written.",
    )

    schedule_parser = subparsers.add_parser(
        "schedule", help="Generate a launchd plist to run `ccm assess` on a daily schedule."
    )
    schedule_parser.add_argument("--hour", type=int, default=9, help="Hour (0-23, local time) to run at. Default: 9.")
    schedule_parser.add_argument("--minute", type=int, default=0, help="Minute (0-59) to run at. Default: 0.")
    schedule_parser.add_argument("--label", default=DEFAULT_LABEL, help=f"launchd job label. Default: {DEFAULT_LABEL}.")
    schedule_parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help="Directory the scheduled job will write assessments to, and where the plist itself is written.",
    )

    return parser


def _run_assess(args: argparse.Namespace) -> int:
    run = _collect(args.catalog)

    args.output_dir.mkdir(parents=True, exist_ok=True)
    restrict_to_owner(args.output_dir, is_dir=True)
    timestamp = run.metadata.generated_at.strftime("%Y%m%dT%H%M%SZ")
    output_path = args.output_dir / f"assessment-{timestamp}.json"
    save_run(run, output_path)

    _print_summary(run)
    print(f"\nSaved assessment evidence to {output_path}")
    return 0


def _run_report(args: argparse.Namespace) -> int:
    run = load_run(args.input) if args.input else _collect(args.catalog)

    args.output_dir.mkdir(parents=True, exist_ok=True)
    restrict_to_owner(args.output_dir, is_dir=True)
    timestamp = run.metadata.generated_at.strftime("%Y%m%dT%H%M%SZ")
    ssp_path = args.output_dir / f"ssp-report-{timestamp}.md"
    poam_path = args.output_dir / f"poam-{timestamp}.md"

    ssp_path.write_text(render_ssp_report(run))
    restrict_to_owner(ssp_path)
    poam_path.write_text(render_poam(run))
    restrict_to_owner(poam_path)

    _print_summary(run)
    print(f"\nWrote {ssp_path}")
    print(f"Wrote {poam_path}")
    return 0


def _run_history(args: argparse.Namespace) -> int:
    assessment_files = sorted(args.output_dir.glob("assessment-*.json"))
    if len(assessment_files) < 2:
        print(
            f"Need at least 2 saved assessments to compare; found {len(assessment_files)}. "
            "Run `ccm assess` again later to build history."
        )
        return 0

    previous_run = load_run(assessment_files[-2])
    current_run = load_run(assessment_files[-1])
    drifts = compare_runs(previous_run, current_run)

    _print_drift_summary(previous_run, current_run, drifts)

    args.output_dir.mkdir(parents=True, exist_ok=True)
    restrict_to_owner(args.output_dir, is_dir=True)
    timestamp = current_run.metadata.generated_at.strftime("%Y%m%dT%H%M%SZ")
    drift_path = args.output_dir / f"drift-{timestamp}.md"
    drift_path.write_text(render_drift_report(previous_run, current_run, drifts))
    restrict_to_owner(drift_path)

    print(f"\nWrote {drift_path}")
    return 0


def _run_schedule(args: argparse.Namespace) -> int:
    if not (0 <= args.hour <= 23) or not (0 <= args.minute <= 59):
        print(f"error: --hour must be 0-23 and --minute must be 0-59 (got {args.hour}:{args.minute})", file=sys.stderr)
        return 1

    # Deliberately not .resolve()d: venv interpreters are often symlinks to
    # a system Python, and resolving would follow that symlink out of the
    # venv's bin/ directory, landing on a `ccm` that doesn't exist there.
    ccm_binary = Path(sys.executable).parent / "ccm"
    if not ccm_binary.is_file():
        print(
            f"warning: {ccm_binary} doesn't exist. The generated plist's "
            "ProgramArguments path is likely wrong; fix it by hand before installing.",
            file=sys.stderr,
        )

    args.output_dir.mkdir(parents=True, exist_ok=True)
    restrict_to_owner(args.output_dir, is_dir=True)

    plist_bytes = build_launchd_plist(
        label=args.label,
        ccm_binary=ccm_binary,
        output_dir=args.output_dir,
        hour=args.hour,
        minute=args.minute,
    )
    plist_path = args.output_dir / f"{args.label}.plist"
    plist_path.write_bytes(plist_bytes)
    restrict_to_owner(plist_path)

    install_path = Path.home() / "Library" / "LaunchAgents" / f"{args.label}.plist"
    print(f"Wrote a launchd schedule to {plist_path}")
    print(f"\nAs written, this runs `ccm assess` daily at {args.hour:02d}:{args.minute:02d} local time.")
    print(
        "\nThis file only exists in this project's output/ so far. Loading it into "
        "launchd is a standing change to your system, so it's left as a deliberate "
        "step rather than something this command does on its own. Review the file, "
        "then, to activate it:\n"
    )
    print(f"  cp {plist_path} {install_path}")
    print(f"  launchctl load {install_path}")
    print("\nTo remove it later:\n")
    print(f"  launchctl unload {install_path}")
    print(f"  rm {install_path}")
    return 0


def _collect(catalog_path: Path) -> AssessmentRun:
    try:
        controls = load_catalog(catalog_path)
    except CatalogError as exc:
        print(f"error loading catalog: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc

    engine = AssessmentEngine(controls, LocalTransport())
    results = engine.run()
    metadata = RunMetadata(
        generated_at=datetime.now(timezone.utc),
        hostname=socket.gethostname(),
        os_version=f"macOS {platform.mac_ver()[0]}",
        ran_as_root=os.geteuid() == 0,
    )
    return AssessmentRun(metadata=metadata, results=results)


def _print_summary(run: AssessmentRun) -> None:
    counts = Counter(result.status for result in run.results)
    print(f"Assessed {len(run.results)} controls on {run.metadata.hostname}:")
    for status in (ControlStatus.PASS, ControlStatus.PARTIAL, ControlStatus.FAIL, ControlStatus.NOT_COLLECTED):
        print(f"  {status.value:<14} {counts.get(status, 0)}")
    if not run.metadata.ran_as_root:
        print(
            "\nNote: not running as root, so some checks (AC-17, AU-8, and parts "
            "of AC-7/IA-5) may show NOT_COLLECTED. Re-run with sudo for full coverage."
        )


def _print_drift_summary(previous: AssessmentRun, current: AssessmentRun, drifts: list[ControlDrift]) -> None:
    counts = Counter(drift.kind for drift in drifts)
    print(
        f"Comparing {previous.metadata.generated_at.strftime('%Y-%m-%d %H:%M UTC')} "
        f"to {current.metadata.generated_at.strftime('%Y-%m-%d %H:%M UTC')}:"
    )
    for kind in DriftKind:
        print(f"  {kind.value:<17} {counts.get(kind, 0)}")

    regressed = [drift for drift in drifts if drift.kind == DriftKind.REGRESSED]
    if regressed:
        print("\nRegressed:")
        for drift in regressed:
            print(f"  {drift.control_id}: {drift.previous_status.value} -> {drift.current_status.value}")


if __name__ == "__main__":
    raise SystemExit(main())
