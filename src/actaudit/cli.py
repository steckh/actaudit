"""Command-line interface: `actaudit scan`, `report`, `fix`, `compare`, `init`, `rules`, `explain` and `banner`."""

from __future__ import annotations

import argparse
import difflib
import os
import shutil
import sys
import tempfile
from pathlib import Path

from . import __version__
from .banner import show as show_banner
from .banner import write_svg
from .baseline import BaselineError, compare_reports, load_baseline
from .config import Config, ConfigError, find_config, load_config
from .fix import plan_fixes, write_fixes
from .html_report import render_html
from .init import initialize
from .models import Severity
from .remote import RemoteError, fetch_repository, is_github_link, parse_spec
from .reporting import (
    render_compact,
    render_github,
    render_json,
    render_rule,
    render_rules_markdown,
    render_rules_table,
    render_sarif,
    render_text,
    score_line,
    summary_line,
)
from .resolve import DependencyResolver, default_cache_dir
from .rules import Options, find_rule
from .scanner import scan
from .score import compute_score, parse_weights

COMMANDS = ("scan", "report", "fix", "compare", "init", "rules", "explain", "banner")
EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def _severity(value: str) -> Severity:
    try:
        return Severity.parse(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


_UNSET = object()  # --fail-on not given: the config file or the default decides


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
    _add_scan_options(scan_cmd, formats=("text", "compact", "json", "sarif", "html", "github"), default_format="text",
                      output=None, score=False)
    report_cmd = commands.add_parser(
        "report", help="write an HTML report: posture overview, threat paths, findings and score",
        description="Scan like `actaudit scan` and write a self-contained HTML report.")
    _add_scan_options(report_cmd, formats=("html",), default_format="html", output="actaudit-report.html",
                      score=True)
    report_cmd.set_defaults(fail_on=None)  # a report is for reading; use `scan` to gate CI

    fix_cmd = commands.add_parser(
        "fix", help="move untrusted `${{ }}` in run: scripts into env: (shows a diff; --write applies it)",
        description="Rewrite template injections (AA001) in `run:` scripts to pass the value through `env:`. Only "
                    "edits that keep the script's behaviour are made; the rest are listed with a suggestion. Every "
                    "change is verified (re-parsed and rescanned) before it is written. Permissions and other "
                    "settings are never changed.")
    fix_cmd.add_argument("paths", nargs="*", metavar="PATH",
                         help="files or directories to fix (default: the current directory)")
    mode = fix_cmd.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="show the diff without changing files (default)")
    mode.add_argument("--write", action="store_true", help="apply the verified changes to the files")
    fix_cmd.add_argument("--no-color", action="store_true", help="disable colored output")

    compare_cmd = commands.add_parser("compare", help="show what changed between two JSON reports")
    compare_cmd.add_argument("old", type=Path, help="the earlier report (e.g. from the base branch)")
    compare_cmd.add_argument("new", type=Path, help="the later report")
    compare_cmd.add_argument("--fail-on", type=_fail_on, default=Severity.HIGH, metavar="LEVEL",
                             help="exit with status 1 if a new or worsened finding is at least LEVEL (default: high)")

    init_cmd = commands.add_parser(
        "init", help="set up actaudit in a repository: a config file and, with --workflow, a CI workflow",
        description="Write .github/actaudit.yml with the default settings, commented, plus suggestions from a scan "
                    "of the repository (test data to exclude, your organization to trust). With --workflow, also "
                    "write .github/workflows/actaudit.yml, which runs actaudit on pushes and pull requests and "
                    "uploads the results to code scanning. Existing files are left alone unless --force is given.")
    init_cmd.add_argument("path", nargs="?", default=".", metavar="PATH",
                          help="the repository (default: the current directory)")
    init_cmd.add_argument("--workflow", action="store_true", help="also write a workflow that runs actaudit in CI")
    init_cmd.add_argument("--force", action="store_true", help="overwrite files that already exist")

    rules_cmd = commands.add_parser("rules", help="list the rules")
    rules_cmd.add_argument("--markdown", action="store_true", help="print the full rule reference as Markdown")

    explain_cmd = commands.add_parser("explain", help="show the documentation for one rule")
    explain_cmd.add_argument("rule", help="rule id or name, e.g. AA001 or template-injection")

    banner_cmd = commands.add_parser(
        "banner", help="show the actaudit banner (a giant watching eye)",
        description="Draw the actaudit banner: in 24-bit colour and animated on an interactive terminal, in plain "
                    "ASCII otherwise.")
    banner_cmd.add_argument("--still", action="store_true", help="draw the final frame without animating")
    banner_cmd.add_argument("--no-color", action="store_true", help="plain ASCII, no colour")
    banner_cmd.add_argument("--scale", type=float, metavar="N",
                            help="size of the eye (1 is 144 columns wide; default: fit the terminal)")
    banner_cmd.add_argument("--svg", metavar="FILE",
                            help="write the banner as an animated SVG instead ('-' for stdout)")
    return parser


def _weights(value: str) -> dict:
    try:
        return parse_weights(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def _add_scan_options(scan_cmd: argparse.ArgumentParser, *, formats: tuple[str, ...], default_format: str,
                      output: str | None, score: bool) -> None:
    scan_cmd.add_argument("paths", nargs="*", metavar="PATH",
                          help="files or directories to scan (default: the current directory), or a github.com "
                               "link")
    scan_cmd.add_argument("--repo", metavar="OWNER/REPO[@REF] or URL",
                          help="download and scan a public GitHub repository's workflows (read-only); a link to a "
                               "branch, tag, commit, pull request or workflow file works too")
    scan_cmd.add_argument("-f", "--format", choices=formats, default=default_format,
                          help="text (default for scan): findings with code and fix; compact: one line each; json; "
                               "sarif (code scanning); html; github (pull request annotations)"
                          if len(formats) > 1 else argparse.SUPPRESS)
    scan_cmd.add_argument("-o", "--output", metavar="FILE", default=output,
                          help=f"write the report to FILE (default: {output or 'stdout'})")
    scored = scan_cmd.add_mutually_exclusive_group()
    scored.add_argument("--score", dest="score", action="store_true", default=score,
                        help="include the security score" + (" (default)" if score else ""))
    scored.add_argument("--no-score", dest="score", action="store_false",
                        help="leave the security score out" + ("" if score else " (default)"))
    scan_cmd.add_argument("--score-weights", type=_weights, metavar="LEVEL=POINTS,...",
                          help="points each finding costs by severity (default: critical=25,high=10,medium=4,low=1)")
    scan_cmd.add_argument("--min-severity", type=_severity, default=None, metavar="LEVEL",
                          help="hide findings below LEVEL: info, low, medium, high, critical (default: low)")
    scan_cmd.add_argument("--fail-on", type=_fail_on, default=_UNSET, metavar="LEVEL",
                          help="exit with status 1 if a finding is at least LEVEL, or 'none' (default: high)")
    scan_cmd.add_argument("--ignore", action="append", default=[], metavar="RULE",
                          help="skip a rule by id or name; repeat or separate with commas")
    scan_cmd.add_argument("--scope", choices=("all", "workflows", "code"), default=None,
                          help="what to check: all (default), workflows (GitHub Actions only) or code (every other "
                               "file: secrets, Python, shell, Dockerfiles)")
    scan_cmd.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                          help="skip files whose path matches GLOB; repeatable")
    scan_cmd.add_argument("--trust-owner", action="append", default=[], metavar="OWNER",
                          help="treat actions from OWNER like GitHub's own when checking pins; repeatable")
    configured = scan_cmd.add_mutually_exclusive_group()
    configured.add_argument("--config", type=Path, metavar="FILE",
                            help="read settings from FILE (default: .github/actaudit.yml or .actaudit.yml in the "
                                 "scanned repository, if there is one)")
    configured.add_argument("--no-config", action="store_true", help="ignore any config file")
    scan_cmd.add_argument("--baseline", metavar="FILE", type=Path,
                          help="compare with an earlier JSON report: hide findings already in it, report what is "
                               "new or resolved, and apply --fail-on to new findings only")
    scan_cmd.add_argument("--include-baselined", action="store_true",
                          help="with --baseline, also list findings that were already in the baseline")
    network = scan_cmd.add_argument_group(
        "third-party dependencies (network access, off by default; set GITHUB_TOKEN for higher API limits)")
    network.add_argument("--resolve-remote", action="store_true",
                         help="download the action.yml / workflow files of third-party actions and reusable "
                              "workflows (read-only) to follow data flows into them and check their own pins")
    network.add_argument("--verify-pins", action="store_true",
                         help="check that `@<sha> # vX.Y.Z` comments name a tag pointing at that commit "
                              "(GitHub API; implies --resolve-remote)")
    network.add_argument("--cache-dir", type=Path, metavar="DIR",
                         help=f"where downloaded files are cached (default: {default_cache_dir()})")
    network.add_argument("--no-cache", action="store_true", help="don't reuse or keep downloaded files")
    scan_cmd.add_argument("--no-color", action="store_true", help="disable colored output")


def _use_color(args: argparse.Namespace) -> bool:
    if args.no_color or getattr(args, "output", None) or getattr(args, "format", "text") not in ("text", "compact") or \
            os.environ.get("NO_COLOR"):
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


def _label(path: Path) -> str:
    """How a scanned path is named in a report: relative to the current directory when inside it, else its name."""
    resolved, here = path.resolve(), Path.cwd().resolve()
    if resolved == here:
        return here.name or resolved.as_posix()
    try:
        return resolved.relative_to(here).as_posix()
    except ValueError:
        return resolved.name or resolved.as_posix()


def _github_target(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    """`actaudit https://github.com/...`: a link in place of a path means --repo."""
    links = [p for p in args.paths if is_github_link(p) and not Path(p).exists()]
    if not links:
        return
    if len(args.paths) > 1 or args.repo:
        parser.error("give one github.com link, or local PATHs, not both")
    args.repo, args.paths = links[0], []


def _missing_repo_hint(paths: list[str]) -> str | None:
    """`actaudit octo/repo` with no such directory: they probably meant the GitHub repository."""
    for path in paths:
        if Path(path).exists() or path.count("/") != 1:
            continue
        try:
            owner, repo, _ = parse_spec(path)
        except RemoteError:
            continue
        return f"there is no directory {path!r} here; to scan GitHub's {owner}/{repo}, run `actaudit --repo {path}`"
    return None


def _run_scan(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    _github_target(args, parser)
    if args.repo and args.paths:
        parser.error("give either PATHs or --repo, not both")
    hint = None if args.repo else _missing_repo_hint(args.paths)
    if hint:
        print(f"actaudit: {hint}", file=sys.stderr)
        return EXIT_ERROR
    config = Config()
    if not args.no_config and not args.repo:
        path = args.config or find_config([Path(p) for p in args.paths or ["."]])
        if path is not None:
            try:
                config = load_config(path)
            except ConfigError as exc:
                print(f"actaudit: {exc}", file=sys.stderr)
                return EXIT_ERROR
    elif args.config is not None:  # with --repo: the file applies to that repository
        try:
            config = load_config(args.config)
        except ConfigError as exc:
            print(f"actaudit: {exc}", file=sys.stderr)
            return EXIT_ERROR
    if args.min_severity is None:
        args.min_severity = config.min_severity if config.min_severity is not None else Severity.LOW
    if args.score_weights is None:
        args.score_weights = config.score_weights
    if args.fail_on is _UNSET:
        args.fail_on = config.fail_on if config.fail_on_set else Severity.HIGH
    ignore = _resolve_ignores(args.ignore, parser) | config.ignored_rules
    owners = [*args.trust_owner, *config.trusted_owners]
    options = Options(trusted_owners=frozenset(o.lower() for o in owners))
    baseline = None
    if args.baseline is not None:
        try:
            baseline = load_baseline(args.baseline)
        except BaselineError as exc:
            print(f"actaudit: {exc}", file=sys.stderr)
            return EXIT_ERROR
    dependencies = None
    if args.resolve_remote or args.verify_pins:
        dependencies = DependencyResolver(
            cache_dir=None if args.no_cache else (args.cache_dir or default_cache_dir()),
            token=os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"),
            verify_pins=args.verify_pins,
        )
    scope = args.scope or config.scope or "all"
    settings = dict(scope=scope, min_severity=args.min_severity, ignore=ignore,
                    excludes=[*args.exclude, *config.excludes], options=options, baseline=baseline,
                    include_baselined=args.include_baselined, dependencies=dependencies,
                    suppressions=config.suppressions)

    if args.repo:
        with tempfile.TemporaryDirectory(prefix="actaudit-") as tmp:
            try:
                fetched = fetch_repository(args.repo, Path(tmp), code=scope != "workflows")
            except RemoteError as exc:
                print(f"actaudit: {exc}", file=sys.stderr)
                return EXIT_ERROR
            print(f"Scanning {fetched.label} ({len(fetched.files)} files)", file=sys.stderr)
            if fetched.truncated:
                print("actaudit: warning: the repository is large; only part of it was fetched", file=sys.stderr)
            repository = f"{fetched.owner}/{fetched.repo}"
            result = scan([Path(tmp)], display_base=Path(tmp), repository=repository, **settings)
            target = fetched.label
            if fetched.focus is not None:  # a link to one file: the whole repository is analysed, that file reported
                if fetched.focus in fetched.files:
                    result.findings = [f for f in result.findings if f.location.path == fetched.focus]
                    target = f"{fetched.label}: {fetched.focus}"
                    print(f"Reporting {fetched.focus} only (the other files were analysed for flows into it)",
                          file=sys.stderr)
                else:
                    kind = "a workflow or action file" if scope == "workflows" else "a file actaudit checks"
                    print(f"actaudit: {fetched.focus} isn't {kind}; showing the whole repository", file=sys.stderr)
    else:
        result = scan([Path(p) for p in (args.paths or ["."])], **settings)
        target = ", ".join(_label(Path(p)) for p in args.paths or ["."])

    score = None
    if args.score and result.scanned:  # nothing scanned is not a perfect score
        score = compute_score([*result.findings, *result.baselined], args.score_weights)
    if args.format == "json":
        report = render_json(result, score=score)
    elif args.format == "sarif":
        report = render_sarif(result)
    elif args.format == "html":
        report = render_html(result, target=target, score=score)
    elif args.format == "github":
        report = render_github(result)
    elif args.format == "compact":
        report = render_compact(result, color=_use_color(args))
    else:
        width = min(shutil.get_terminal_size((100, 24)).columns, 120)
        report = render_text(result, color=_use_color(args), width=width, score=score,
                             hints=not args.output and args.command == "scan")

    if args.output:
        Path(args.output).write_text(report, encoding="utf-8")
        print(summary_line(result), file=sys.stderr)
        if score is not None:
            print(score_line(score), file=sys.stderr)
        if args.format == "html":
            print(f"Wrote {args.output}", file=sys.stderr)
        for error in [*result.errors, *result.notes]:
            print(f"warning: {error}", file=sys.stderr)
    else:
        sys.stdout.write(report)

    if not result.scanned and result.errors:
        return EXIT_ERROR
    gating = result.baseline.worse if result.baseline is not None else result.findings
    if args.fail_on is not None and any(f.severity >= args.fail_on for f in gating):
        return EXIT_FINDINGS
    return EXIT_OK


def _run_compare(args: argparse.Namespace) -> int:
    try:
        old, new = load_baseline(args.old), load_baseline(args.new)
    except BaselineError as exc:
        print(f"actaudit: {exc}", file=sys.stderr)
        return EXIT_ERROR
    added, resolved, changed = compare_reports(old, new)
    out = []
    for title, entries in (("New", added), ("Resolved", resolved)):
        out.append(f"{title} ({len(entries)}):")
        out += [f"  {e.severity.label.upper():<8} {e.rule_id} {e.path}:{e.line}  {e.message.split('. ')[0]}"
                for e in entries] or ["  none"]
    out.append(f"Severity changed ({len(changed)}):")
    out += [f"  {a.severity.label} -> {b.severity.label}  {b.rule_id} {b.path}:{b.line}"
            for a, b in changed] or ["  none"]
    sys.stdout.write("\n".join(out) + "\n")
    worse = added + [b for a, b in changed if b.severity > a.severity]
    if args.fail_on is not None and any(e.severity >= args.fail_on for e in worse):
        return EXIT_FINDINGS
    return EXIT_OK


def _run_fix(args: argparse.Namespace) -> int:
    result = plan_fixes([Path(p) for p in (args.paths or ["."])])
    color = _use_color(args)

    def paint(text: str, code: str) -> str:
        return f"\033[{code}m{text}\033[0m" if color else text

    out: list[str] = []
    for plan in result.changed:
        for line in plan.diff().splitlines():
            code = "1" if line.startswith(("---", "+++")) else "36" if line.startswith("@@") else \
                "32" if line.startswith("+") else "31" if line.startswith("-") else ""
            out.append(paint(line, code) if code else line)
    fixed = sum(p.replaced for p in result.changed)
    steps = sum(len(p.steps) for p in result.changed)
    if result.reviews:
        out += ["", f"Needs manual review ({len(result.reviews)}):"]
        for review in result.reviews:
            out.append(f"  {review.path}:{review.line}:{review.column}  {review.expression}")
            out.append(f"      {review.reason}" + (f"; suggested: {review.suggestion}" if review.suggestion else ""))
    for error in result.errors:
        out.append(paint(f"warning: {error}", "33"))
    if out:
        out.append("")
    if not fixed:
        out.append("No template injection can be fixed automatically." if result.reviews else
                   "Nothing to fix: no template injections found.")
    elif not result.verified:
        out.append("The fix could not be verified, so no file was changed.")
    else:
        files = len(result.changed)
        what = f"{fixed} expression{'s' if fixed != 1 else ''} in {steps} step{'s' if steps != 1 else ''} " \
               f"({files} file{'s' if files != 1 else ''})"
        verified = f"verified: the files parse to the intended workflows and {result.removed} template " \
                   "injection finding(s) are gone with nothing new"
        if args.write:
            write_fixes(result)
            out.append(f"Moved {what} into env:, {verified}.")
        else:
            out.append(f"Would move {what} into env:, {verified}. Run with --write to apply.")
    sys.stdout.write("\n".join(out) + "\n")
    if fixed and not result.verified:
        return EXIT_ERROR
    return EXIT_OK


def _run_init(args: argparse.Namespace) -> int:
    target = Path(args.path)
    if not target.is_dir():
        print(f"actaudit: {args.path}: not a directory", file=sys.stderr)
        return EXIT_ERROR
    done = initialize(target, workflow=args.workflow, force=args.force, result=scan([target]))
    for path in done.written:
        print(f"Wrote {path}")
    for path in done.skipped:
        print(f"Kept {path}: it already exists (--force replaces it)")
    try:  # what `actaudit` will now report, with the settings just written
        config = load_config(find_config([target]) or done.root / ".github" / "actaudit.yml")
    except ConfigError as exc:
        print(f"actaudit: {exc}", file=sys.stderr)
        return EXIT_ERROR
    result = scan([target], min_severity=config.min_severity or Severity.LOW, ignore=config.ignored_rules,
                  excludes=config.excludes, suppressions=config.suppressions,
                  options=Options(trusted_owners=frozenset(o.lower() for o in config.trusted_owners)))
    print(summary_line(result))
    print()
    if result.findings:
        print("Next: run `actaudit` to see the findings, `actaudit explain RULE` to read about one.")
    if done.written and any(p.endswith("actaudit.yml") and "workflows" in p for p in done.written):
        print("Commit .github/workflows/actaudit.yml to check every pull request. Code scanning results need the "
              "repository to be public or to have GitHub Advanced Security; the pull request annotations work "
              "everywhere.")
    elif not args.workflow:
        print("To check every pull request in CI, run `actaudit init --workflow`.")
    return EXIT_OK


def _command_typo(argv: list[str]) -> str | None:
    """`actaudit scna`: a word that isn't a file and looks like a command is a typo, not a path to scan."""
    if not argv or argv[0].startswith("-") or argv[0] in COMMANDS or Path(argv[0]).exists():
        return None
    match = difflib.get_close_matches(argv[0].lower(), COMMANDS, n=1, cutoff=0.6)
    return match[0] if match else None


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    typo = _command_typo(argv)
    if typo is not None:
        print(f"actaudit: unknown command {argv[0]!r}; did you mean `actaudit {typo}`? (`actaudit --help` lists "
              "the commands)", file=sys.stderr)
        return EXIT_ERROR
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
        sys.stdout.write(render_rule(rule, width=min(shutil.get_terminal_size((100, 24)).columns, 100) - 1))
        return EXIT_OK
    if args.command == "banner":
        if args.svg:
            write_svg(args.svg)
        else:
            show_banner(sys.stdout, color=_use_color(args), animate=not args.still, scale=args.scale)
        return EXIT_OK
    if args.command == "compare":
        return _run_compare(args)
    if args.command == "fix":
        return _run_fix(args)
    if args.command == "init":
        return _run_init(args)
    return _run_scan(args, parser)
