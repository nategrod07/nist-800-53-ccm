"""Command-line entry point: `ccm assess` and `ccm report`.

Two subcommands, kept separate on purpose:
- `assess` shells out to the system and collects fresh evidence.
- `report` turns a saved assessment into Markdown, only re-collecting
  evidence if no saved run was given to work from. That matches how
  evidence collection actually works: you don't want report formatting to
  require re-running (possibly privileged) system checks.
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
from ccm.engine import AssessmentEngine
from ccm.models import AssessmentRun, ControlStatus, RunMetadata
from ccm.persistence import load_run, restrict_to_owner, save_run
from ccm.report import render_poam, render_ssp_report

DEFAULT_CATALOG_PATH = Path(__file__).resolve().parent.parent / "catalog" / "controls.yaml"
DEFAULT_OUTPUT_DIR = Path(__file__).resolve().parent.parent / "output"


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "assess":
        return _run_assess(args)
    if args.command == "report":
        return _run_report(args)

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


def _collect(catalog_path: Path) -> AssessmentRun:
    try:
        controls = load_catalog(catalog_path)
    except CatalogError as exc:
        print(f"error loading catalog: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc

    engine = AssessmentEngine(controls)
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


if __name__ == "__main__":
    raise SystemExit(main())
