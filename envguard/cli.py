"""Command-line interface for envguard."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Optional, Sequence

from . import __version__
from .rules import DEFAULT_RULES, list_rules
from .scanner import (
    DEFAULT_EXCLUDES,
    DEFAULT_MIN_ENTROPY,
    MAX_FILE_SIZE,
    load_baseline,
    parse_size,
    scan_files,
    scan_git_tracked,
    write_baseline,
)

_SEVERITY_RANK = {"medium": 1, "high": 2}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="envguard",
        description=(
            "Scan repositories and files for leaked secrets and credentials. "
            "Matches are always redacted; exit code is non-zero when the threshold is met."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  envguard .\n"
            "  envguard . --git --json\n"
            "  envguard . --write-baseline .envguard-baseline.json\n"
            "  envguard . --baseline .envguard-baseline.json --fail-on high\n"
        ),
    )
    parser.add_argument("roots", nargs="*", metavar="ROOT", help="Directory or file(s) to scan (default: .)")
    parser.add_argument(
        "--git",
        action="store_true",
        help="Scan only Git-tracked files in ROOT (respects .gitignore)",
    )
    parser.add_argument(
        "--min-entropy",
        type=float,
        default=DEFAULT_MIN_ENTROPY,
        metavar="BITS",
        help=f"Entropy threshold for generic secrets (default: {DEFAULT_MIN_ENTROPY})",
    )
    parser.add_argument(
        "--max-file-size",
        default=f"{MAX_FILE_SIZE}B",
        metavar="SIZE",
        help="Skip files larger than SIZE (default: 2MB)",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="PATTERN",
        help="Exclude matching name or relative path (repeatable)",
    )
    parser.add_argument(
        "--no-default-excludes",
        action="store_true",
        help="Disable default exclusions (.git, .venv, node_modules, dist, ...)",
    )
    parser.add_argument("--skip-hidden", action="store_true", help="Skip dotfiles and hidden directories")
    parser.add_argument("--follow-symlinks", action="store_true", help="Follow symbolic links")
    parser.add_argument(
        "--baseline",
        metavar="FILE",
        help="Ignore findings whose fingerprint is listed in FILE",
    )
    parser.add_argument(
        "--write-baseline",
        metavar="FILE",
        help="Save current findings as a secret-free fingerprint baseline and exit 0",
    )
    parser.add_argument(
        "--fail-on",
        choices=("none", "medium", "high"),
        default="medium",
        help="Minimum severity that causes exit code 1 (default: medium)",
    )
    parser.add_argument("--list-rules", action="store_true", help="List built-in detection rules")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON report")
    parser.add_argument("-q", "--quiet", action="store_true", help="Suppress human-readable report")
    parser.add_argument("-v", "--version", action="version", version=f"envguard {__version__}")
    return parser


def _print_report(result, *, quiet: bool) -> None:
    if quiet:
        return
    if result.errors:
        print(
            f"Warning: {len(result.errors)} item(s) could not be read (details on stderr)",
            file=sys.stderr,
        )
        for message in result.errors:
            print(f"  ! {message}", file=sys.stderr)

    count = len(result.findings)
    total = result.scanned_files
    if count == 0:
        extra = f" | {result.suppressed} suppressed" if result.suppressed else ""
        print(f"envguard scan: {total} file(s) | 0 potential secrets{extra}")
        return

    print(
        f"envguard scan: {total} file(s) | {count} potential secret(s) "
        f"({result.high_count} high, {result.medium_count} medium)"
        + (f" | {result.suppressed} suppressed" if result.suppressed else "")
        + "\n"
    )
    ordered = sorted(
        result.findings,
        key=lambda f: (-_SEVERITY_RANK.get(f.severity, 0), f.display_path, f.line),
    )
    for finding in ordered:
        print(f"[{finding.severity.upper():<6}] {finding.display_path}:{finding.line}  {finding.rule_id}")
        print(f"         {finding.redacted}")
    print("\nSecrets are redacted. Review and rotate any real credentials before committing.")


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        for rule in list_rules():
            print(f"{rule.id:<24} {rule.severity:<7} {rule.description}")
        return 0

    if not 0 <= args.min_entropy <= 8:
        parser.error("--min-entropy must be between 0 and 8")
    try:
        max_file_size = parse_size(args.max_file_size)
    except ValueError as exc:
        parser.error(str(exc))

    roots = args.roots or ["."]
    baseline = None
    if args.baseline:
        try:
            baseline = load_baseline(args.baseline)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            parser.error(f"Cannot read baseline: {exc}")

    if args.git:
        if len(roots) > 1:
            parser.error("--git accepts a single ROOT")
        result = scan_git_tracked(
            roots[0],
            min_entropy=args.min_entropy,
            max_file_size=max_file_size,
            rules=DEFAULT_RULES,
            baseline=baseline,
        )
    else:
        excludes = () if args.no_default_excludes else DEFAULT_EXCLUDES
        excludes = tuple(excludes) + tuple(args.exclude)
        result = scan_files(
            roots,
            min_entropy=args.min_entropy,
            excludes=excludes,
            skip_hidden=args.skip_hidden,
            follow_symlinks=args.follow_symlinks,
            max_file_size=max_file_size,
            rules=DEFAULT_RULES,
            baseline=baseline,
        )

    if args.write_baseline:
        try:
            write_baseline(args.write_baseline, result.findings)
        except OSError as exc:
            print(f"Cannot write baseline: {exc}", file=sys.stderr)
            return 1

    quiet = args.quiet or args.json
    _print_report(result, quiet=quiet)
    if args.json:
        print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))

    if result.errors:
        return 1
    if args.write_baseline:
        return 0
    threshold = _SEVERITY_RANK.get(args.fail_on, 0)
    if threshold and any(_SEVERITY_RANK.get(f.severity, 0) >= threshold for f in result.findings):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
