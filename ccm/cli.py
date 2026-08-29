"""Command-line entry point for `ccm`.

Four subcommands, kept separate on purpose:
- `assess` collects fresh evidence from a target: this machine by
  default, or a remote host with `--ssh user@host`.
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
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from ccm.catalog import CatalogError, load_catalog
from ccm.drift import ControlDrift, DriftKind, compare_runs
from ccm.engine import AssessmentEngine
from ccm.models import AssessmentRun, ControlStatus, RunMetadata
from ccm.persistence import load_run, restrict_to_owner, save_run
from ccm.report import render_drift_report, render_poam, render_ssp_report
from ccm.schedule import DEFAULT_LABEL, build_launchd_plist
from ccm.target import (
    LOCAL_TARGET_NAME,
    SUPPORTED_PLATFORMS,
    PlatformDetectionError,
    Target,
    detect_platform,
    probe_host_facts,
)
from ccm.transport import LocalTransport, SSHTransport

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


def _add_target_arguments(subparser: argparse.ArgumentParser) -> None:
    """Flags describing which system to assess, shared by assess and report."""

    subparser.add_argument(
        "--ssh",
        default=None,
        metavar="USER@HOST",
        help="Assess a remote host over SSH instead of this machine. Key-based auth only.",
    )
    subparser.add_argument(
        "--target-name",
        default=None,
        help="Name recorded in the evidence and used to group drift history. "
        f"Defaults to the SSH destination, or '{LOCAL_TARGET_NAME}' for a local run.",
    )
    subparser.add_argument(
        "--platform",
        choices=SUPPORTED_PLATFORMS,
        default=None,
        help="Override the target's platform. Detected automatically via `uname -s` if omitted.",
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ccm", description="NIST 800-53 continuous control monitor for macOS and Linux hosts."
    )
    subparsers = parser.add_subparsers(dest="command")

    assess_parser = subparsers.add_parser("assess", help="Collect fresh evidence and save the results.")
    assess_parser.add_argument(
        "--catalog", type=Path, default=DEFAULT_CATALOG_PATH, help="Path to the control catalog YAML file."
    )
    assess_parser.add_argument(
        "--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR, help="Directory to write the assessment JSON to."
    )
    _add_target_arguments(assess_parser)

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
    _add_target_arguments(report_parser)

    history_parser = subparsers.add_parser(
        "history", help="Compare the two most recent saved assessments for a target and report what changed."
    )
    history_parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help="Directory containing saved assessment JSON files, and where the drift report is written.",
    )
    history_parser.add_argument(
        "--target-name",
        default=None,
        help="Which target's history to compare. Required only when several targets have saved assessments.",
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
    run = _collect(args.catalog, _build_target(args))

    args.output_dir.mkdir(parents=True, exist_ok=True)
    restrict_to_owner(args.output_dir, is_dir=True)
    output_path = args.output_dir / f"assessment-{_run_slug(run)}.json"
    save_run(run, output_path)

    _print_summary(run)
    print(f"\nSaved assessment evidence to {output_path}")
    return 0


def _run_report(args: argparse.Namespace) -> int:
    run = load_run(args.input) if args.input else _collect(args.catalog, _build_target(args))

    args.output_dir.mkdir(parents=True, exist_ok=True)
    restrict_to_owner(args.output_dir, is_dir=True)
    slug = _run_slug(run)
    ssp_path = args.output_dir / f"ssp-report-{slug}.md"
    poam_path = args.output_dir / f"poam-{slug}.md"

    ssp_path.write_text(render_ssp_report(run))
    restrict_to_owner(ssp_path)
    poam_path.write_text(render_poam(run))
    restrict_to_owner(poam_path)

    _print_summary(run)
    print(f"\nWrote {ssp_path}")
    print(f"Wrote {poam_path}")
    return 0


def _run_history(args: argparse.Namespace) -> int:
    # Drift is only meaningful within a single target. Diffing a Mac
    # against a Linux server would report every control as "changed" and
    # mean nothing, so runs are grouped by the target they assessed.
    runs_by_target = _load_runs_by_target(args.output_dir)
    if not runs_by_target:
        print("No saved assessments found. Run `ccm assess` first.")
        return 0

    target_name = args.target_name
    if target_name is None:
        if len(runs_by_target) > 1:
            print("Several targets have saved assessments. Pick one with --target-name:\n")
            for name, runs in sorted(runs_by_target.items()):
                print(f"  {name} ({len(runs)} assessment(s))")
            return 1
        target_name = next(iter(runs_by_target))

    if target_name not in runs_by_target:
        known = ", ".join(sorted(runs_by_target)) or "none"
        print(f"error: no saved assessments for target {target_name!r}. Known targets: {known}", file=sys.stderr)
        return 1

    runs = runs_by_target[target_name]
    if len(runs) < 2:
        print(
            f"Need at least 2 saved assessments of {target_name!r} to compare; found {len(runs)}. "
            "Run `ccm assess` against it again later to build history."
        )
        return 0

    previous_run, current_run = runs[-2], runs[-1]
    drifts = compare_runs(previous_run, current_run)

    _print_drift_summary(previous_run, current_run, drifts)

    args.output_dir.mkdir(parents=True, exist_ok=True)
    restrict_to_owner(args.output_dir, is_dir=True)
    drift_path = args.output_dir / f"drift-{_run_slug(current_run)}.md"
    drift_path.write_text(render_drift_report(previous_run, current_run, drifts))
    restrict_to_owner(drift_path)

    print(f"\nWrote {drift_path}")
    return 0


def _load_runs_by_target(output_dir: Path) -> dict[str, list[AssessmentRun]]:
    """Group every saved assessment by the target it assessed, oldest first.

    Grouping reads each file's recorded metadata rather than parsing
    filenames, so a renamed file still lands with the right target.
    """

    grouped: dict[str, list[AssessmentRun]] = defaultdict(list)
    for path in sorted(output_dir.glob("assessment-*.json")):
        try:
            run = load_run(path)
        except (OSError, ValueError, KeyError) as exc:
            print(f"warning: skipping unreadable assessment {path.name}: {exc}", file=sys.stderr)
            continue
        grouped[run.metadata.target_name].append(run)

    for runs in grouped.values():
        runs.sort(key=lambda run: run.metadata.generated_at)
    return dict(grouped)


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


def _build_target(args: argparse.Namespace) -> Target:
    """Turn the target flags into a Target, detecting the platform if needed."""

    if args.ssh:
        transport = SSHTransport(args.ssh)
        default_name = args.ssh
    else:
        transport = LocalTransport()
        default_name = LOCAL_TARGET_NAME

    platform_name = args.platform
    if platform_name is None:
        try:
            platform_name = detect_platform(transport)
        except PlatformDetectionError as exc:
            print(f"error: {exc}", file=sys.stderr)
            if args.ssh:
                print(
                    f"hint: confirm `ssh {args.ssh}` works without a password prompt, "
                    "then try again. ccm never handles SSH passwords.",
                    file=sys.stderr,
                )
            raise SystemExit(1) from exc

    return Target(name=args.target_name or default_name, platform=platform_name, transport=transport)


def _collect(catalog_path: Path, target: Target) -> AssessmentRun:
    try:
        controls = load_catalog(catalog_path)
    except CatalogError as exc:
        print(f"error loading catalog: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc

    results = AssessmentEngine(controls, target).run()

    # Host facts come from the target itself, not from this machine. An
    # SSH run that recorded the local hostname would put the wrong system's
    # name on the evidence.
    facts = probe_host_facts(target)
    metadata = RunMetadata(
        generated_at=datetime.now(timezone.utc),
        hostname=facts.hostname,
        os_version=facts.os_version,
        ran_as_root=facts.is_root,
        target_name=target.name,
        platform=target.platform,
        transport=target.transport.description,
    )
    return AssessmentRun(metadata=metadata, results=results)


def _slugify(value: str) -> str:
    """Make a target name safe to embed in a filename."""

    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", value).strip("-.").lower()
    return slug or "target"


def _run_slug(run: AssessmentRun) -> str:
    """Filename stem identifying which target a run covers, and when."""

    timestamp = run.metadata.generated_at.strftime("%Y%m%dT%H%M%SZ")
    return f"{_slugify(run.metadata.target_name)}-{timestamp}"


def _print_summary(run: AssessmentRun) -> None:
    counts = Counter(result.status for result in run.results)
    print(
        f"Assessed {len(run.results)} controls on {run.metadata.target_name} "
        f"[{run.metadata.platform}] ({run.metadata.hostname}, {run.metadata.os_version}):"
    )
    for status in (ControlStatus.PASS, ControlStatus.PARTIAL, ControlStatus.FAIL, ControlStatus.NOT_COLLECTED):
        print(f"  {status.value:<14} {counts.get(status, 0)}")
    if not run.metadata.ran_as_root:
        print(
            "\nNote: not running as root on the target, so some checks may show "
            "NOT_COLLECTED. Re-run elevated for full coverage."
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
