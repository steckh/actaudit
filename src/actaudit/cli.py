"""Command-line interface: `actaudit scan`, `actaudit rules`, `actaudit explain`."""

from __future__ import annotations

import argparse
import os
import shutil
import sys
import tempfile
from pathlib import Path

from . import __version__
from .models import Severity
from .remote import RemoteError, fetch_repository
from .reporting import (
    render_json,
    render_rule,
    render_rules_markdown,
    render_rules_table,
    render_sarif,
    render_text,
    summary_line,
)
from .rules import Options, find_rule
from .scanner import scan

COMMANDS = ("scan", "rules", "explain")
EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def _severity(value: str) -> Severity:
    try:
        return Severity.parse(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def _fail_on(value: str) -> Severity | None:
    return None if value.strip().lower() == "none" else _severity(value)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="actaudit",
        description="Find exploitable security problems in GitHub Actions workflows.",
        epilog="Running `actaudit PATH` is the same as `actaudit scan PATH`.",
    )
    parser.add_argument("--version", action="version", version=f"actaudit {__version__}")
    commands = parser.add_subparsers(dest="command", metavar="COMMAND")

    scan_cmd = commands.add_parser("scan", help="scan workflow and composite action files (default)")
    scan_cmd.add_argument("paths", nargs="*", metavar="PATH",
                          help="files or directories to scan (default: the current directory)")
    scan_cmd.add_argument("--repo", metavar="OWNER/REPO[@REF]",
                          help="download and scan a public GitHub repository's workflows (read-only)")
    scan_cmd.add_argument("-f", "--format", choices=("text", "json", "sarif"), default="text")
    scan_cmd.add_argument("-o", "--output", metavar="FILE", help="write the report to FILE instead of stdout")
    scan_cmd.add_argument("--min-severity", type=_severity, default=Severity.LOW, metavar="LEVEL",
                          help="hide findings below LEVEL: info, low, medium, high, critical (default: low)")
    scan_cmd.add_argument("--fail-on", type=_fail_on, default=Severity.HIGH, metavar="LEVEL",
                          help="exit with status 1 if a finding is at least LEVEL, or 'none' (default: high)")
    scan_cmd.add_argument("--ignore", action="append", default=[], metavar="RULE",
                          help="skip a rule by id or name; repeat or separate with commas")
    scan_cmd.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                          help="skip files whose path matches GLOB; repeatable")
    scan_cmd.add_argument("--trust-owner", action="append", default=[], metavar="OWNER",
                          help="treat actions from OWNER like GitHub's own when checking pins; repeatable")
    scan_cmd.add_argument("--no-color", action="store_true", help="disable colored output")

    rules_cmd = commands.add_parser("rules", help="list the rules")
    rules_cmd.add_argument("--markdown", action="store_true", help="print the full rule reference as Markdown")

    explain_cmd = commands.add_parser("explain", help="show the documentation for one rule")
    explain_cmd.add_argument("rule", help="rule id or name, e.g. AA001 or template-injection")
    return parser


def _use_color(args: argparse.Namespace) -> bool:
    if args.no_color or args.output or args.format != "text" or os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    if not sys.stdout.isatty():
        return False
    if os.name == "nt":
        try:  # enable ANSI escape handling in classic Windows consoles
            import ctypes

            kernel32 = ctypes.windll.kernel32
            handle = kernel32.GetStdHandle(-11)
            mode = ctypes.c_uint32()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                kernel32.SetConsoleMode(handle, mode.value | 0x0004)
        except Exception:
            return False
    return True


def _resolve_ignores(values: list[str], parser: argparse.ArgumentParser) -> set[str]:
    ids = set()
    for value in values:
        for item in filter(None, (part.strip() for part in value.split(","))):
            rule = find_rule(item)
            if rule is None:
                parser.error(f"unknown rule {item!r}; see `actaudit rules`")
            ids.add(rule.info.id)
    return ids


def _run_scan(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    if args.repo and args.paths:
        parser.error("give either PATHs or --repo, not both")
    ignore = _resolve_ignores(args.ignore, parser)
    options = Options(trusted_owners=frozenset(o.lower() for o in args.trust_owner))
    settings = dict(min_severity=args.min_severity, ignore=ignore, excludes=args.exclude, options=options)

    if args.repo:
        with tempfile.TemporaryDirectory(prefix="actaudit-") as tmp:
            try:
                fetched = fetch_repository(args.repo, Path(tmp))
            except RemoteError as exc:
                print(f"actaudit: {exc}", file=sys.stderr)
                return EXIT_ERROR
            print(f"Scanning {fetched.label} ({len(fetched.files)} files)", file=sys.stderr)
            if fetched.truncated:
                print("actaudit: warning: the repository is large; only part of it was fetched", file=sys.stderr)
            repository = f"{fetched.owner}/{fetched.repo}"
            result = scan([Path(tmp)], display_base=Path(tmp), repository=repository, **settings)
    else:
        result = scan([Path(p) for p in (args.paths or ["."])], **settings)

    if args.format == "json":
        report = render_json(result)
    elif args.format == "sarif":
        report = render_sarif(result)
    else:
        width = min(shutil.get_terminal_size((100, 24)).columns, 120)
        report = render_text(result, color=_use_color(args), width=width)

    if args.output:
        Path(args.output).write_text(report, encoding="utf-8")
        print(summary_line(result), file=sys.stderr)
        for error in result.errors:
            print(f"warning: {error}", file=sys.stderr)
    else:
        sys.stdout.write(report)

    if not result.files and result.errors:
        return EXIT_ERROR
    if args.fail_on is not None and any(f.severity >= args.fail_on for f in result.findings):
        return EXIT_FINDINGS
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or (argv[0] not in COMMANDS and argv[0] not in ("-h", "--help", "--version")):
        argv.insert(0, "scan")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")

    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "rules":
        sys.stdout.write(render_rules_markdown() if args.markdown else render_rules_table())
        return EXIT_OK
    if args.command == "explain":
        rule = find_rule(args.rule)
        if rule is None:
            parser.error(f"unknown rule {args.rule!r}; see `actaudit rules`")
        sys.stdout.write(render_rule(rule))
        return EXIT_OK
    return _run_scan(args, parser)
