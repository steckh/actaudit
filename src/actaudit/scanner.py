"""Finds workflow files, runs the analysis and the rules, and applies suppressions and filters."""

from __future__ import annotations

import functools
import os
import re
from collections.abc import Iterable
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from dataclasses import dataclass, field, replace
from fnmatch import fnmatch
from pathlib import Path
from pickle import PicklingError
from typing import Any

from .analysis import Analysis, analyze_all
from .baseline import BaselineDiff, BaselineEntry, compare
from .config import Suppression
from .models import Category, Confidence, Finding, Location, Severity
from .resolve import DependencyResolver
from .rules import RULES, Options
from .rules.untrusted_checkout import LOW_VALUE_NOTE
from .yamlio import ACTION_FILENAMES, Document, LoadError, classify, load_yaml

SKIP_DIRS = frozenset({
    ".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".nox", ".mypy_cache", ".pytest_cache",
    ".ruff_cache", "site-packages", "dist", "build", ".next", "vendor",
})
_REMOTE_URL = re.compile(r"url\s*=\s*\S*github\.com[:/]([\w.-]+)/([\w.-]+?)(?:\.git)?/?\s*$", re.MULTILINE)
_SUPPRESS = re.compile(r"(?:#|//|--|/\*|<!--|;|\*|')\s*actaudit:\s*ignore(?:\[([^\]]*)\])?", re.IGNORECASE)
_COMMENT_START = ("#", "//", "--", "/*", "<!--", ";", "*", "'", "REM ")
SCOPES = ("all", "workflows", "code")


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    files: list[str] = field(default_factory=list)  # display paths of analyzed workflow/action files
    code_files: list[str] = field(default_factory=list)  # display paths of other files checked by the code rules
    errors: list[str] = field(default_factory=list)
    suppressed: int = 0
    baseline: BaselineDiff | None = None  # set when compared with --baseline
    hidden_baselined: int = 0  # unchanged baseline findings left out of `findings`
    baselined: list[Finding] = field(default_factory=list, repr=False)  # those findings, for the score
    notes: list[str] = field(default_factory=list)  # warnings from resolving third-party dependencies
    documents: list[Document] = field(default_factory=list, repr=False)
    analyses: list = field(default_factory=list, repr=False)  # Analysis objects, for posture reporting
    languages: dict[str, int] = field(default_factory=dict)  # code files checked, by language

    @property
    def scanned(self) -> int:
        """How many files were checked, workflows and code together."""
        return len(self.files) + len(self.code_files)


@dataclass
class _CodeLines:
    """Enough of a code file for inline suppressions: the lines that mention `actaudit:`."""

    path: Path
    markers: dict[int, str]

    def line(self, number: int) -> str:
        return self.markers.get(number, "")


def discover(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    found = []
    for dirpath, dirnames, filenames in os.walk(target):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        found += [Path(dirpath) / f for f in sorted(filenames) if f.lower().endswith((".yml", ".yaml"))]
    return found


def find_repo_root(start: Path) -> Path:
    """Nearest directory that holds `.github` or `.git`; local `uses: ./...` paths are relative to it."""
    for candidate in (start, *start.parents):
        if (candidate / ".github").is_dir() or (candidate / ".git").exists():
            return candidate
    return start


def git_repository(root: Path) -> str | None:
    """`owner/repo` of the GitHub remote in `root/.git/config`, preferring `origin`."""
    try:
        config = (root / ".git" / "config").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    origin = config.find('[remote "origin"]')
    match = _REMOTE_URL.search(config, origin if origin >= 0 else 0) or _REMOTE_URL.search(config)
    return f"{match.group(1)}/{match.group(2)}" if match else None


@functools.lru_cache(maxsize=64)
def _resolved(path: Path) -> Path:
    return path.resolve()


def _display(path: Path, base: Path | None) -> str:
    for anchor in (base, Path.cwd()):
        if anchor is None:
            continue
        try:
            return path.relative_to(_resolved(anchor)).as_posix()
        except ValueError:
            continue
    return path.as_posix()


def _looks_relevant(path: Path) -> bool:
    parts = [p.lower() for p in path.parts]
    return path.name.lower() in ACTION_FILENAMES or (len(parts) >= 2 and parts[-2:-1] == ["workflows"])


def _suppressed(doc: Document | _CodeLines, finding: Finding) -> bool:
    line = finding.location.line
    for number, own_line in ((line, True), (line - 1, False)):
        text = doc.line(number)
        match = _SUPPRESS.search(text)
        if not match or (not own_line and not text.strip().startswith(_COMMENT_START)):
            continue
        if match.group(1) is None:
            return True
        wanted = {item.strip().lower() for item in match.group(1).split(",")}
        if finding.rule_id.lower() in wanted or finding.rule_name in wanted:
            return True
    return False


def _dedupe(findings: Iterable[Finding]) -> list[Finding]:
    best: dict[tuple, Finding] = {}
    for finding in findings:
        loc = finding.location
        key = (finding.rule_id, loc.path, loc.line, loc.column, finding.message)
        if key not in best or finding.severity > best[key].severity:
            best[key] = finding
    return list(best.values())


# Parsing is pure Python and dominates the run time on big repositories (some keep megabytes of generated
# workflows): past this many bytes, files are parsed in worker processes.
PARALLEL_BYTES = 4 * 1024 * 1024


def _parse_one(path: Path) -> tuple[Any, list[str]] | LoadError | None:
    """`load_yaml(path)`; None for a file that can't be a workflow or action, which isn't parsed at all."""
    if not _looks_relevant(path):
        try:
            with path.open("rb") as handle:
                if b"jobs" not in handle.read():
                    return None  # no `jobs:` key: neither a workflow nor (by its name) an action
        except OSError:
            pass  # load_yaml reports it
    try:
        return load_yaml(path)
    except LoadError as exc:
        return exc


def _parse_all(paths: list[Path]) -> list[tuple[Any, list[str]] | LoadError | None]:
    """`load_yaml` for each path, in parallel when there is enough to parse; errors are returned, not raised."""
    try:
        size = sum(p.stat().st_size for p in paths)
    except OSError:
        size = 0
    workers = min(os.cpu_count() or 1, 8, len(paths))
    if size >= PARALLEL_BYTES and workers > 1 and os.environ.get("ACTAUDIT_SERIAL") != "1":
        try:
            with ProcessPoolExecutor(workers) as pool:
                return list(pool.map(_parse_one, paths, chunksize=max(1, len(paths) // (workers * 4))))
        except (OSError, BrokenProcessPool, PicklingError, RuntimeError):
            pass  # no worker processes here (sandbox, frozen interpreter): parse in this one
    return [_parse_one(p) for p in paths]


def load_documents(targets: Iterable[Path], *, excludes: Iterable[str] = (), display_base: Path | None = None,
                   repository: str | None = None) -> tuple[list[Document], list[str]]:
    documents: list[Document] = []
    repositories: dict[Path, str | None] = {}
    errors: list[str] = []
    seen: set[Path] = set()
    wanted: list[tuple[Path, str, bool]] = []  # (file, display path, named on the command line)
    for target in targets:
        if not target.exists():
            errors.append(f"{target}: no such file or directory")
            continue
        base = display_base or (target if target.is_dir() else None)
        for file in discover(target):
            resolved = file.resolve()
            if resolved in seen:
                continue
            seen.add(resolved)
            display = _display(resolved, base)
            if any(fnmatch(display, pattern) for pattern in excludes):
                continue
            wanted.append((resolved, display, target.is_file()))
    parsed = _parse_all([file for file, _, _ in wanted])
    for (resolved, display, named), result in zip(wanted, parsed, strict=True):
        if result is None:
            if named:
                errors.append(f"{display}: not a GitHub Actions workflow or action")
            continue
        if isinstance(result, LoadError):
            if _looks_relevant(resolved) or named:
                errors.append(f"{display}: {result}")
            continue
        data, lines = result
        kind = classify(resolved, data)
        if kind is None:
            if named:
                errors.append(f"{display}: not a GitHub Actions workflow or action")
            continue
        root = find_repo_root(resolved.parent)
        if root not in repositories:
            repositories[root] = repository or git_repository(root)
        documents.append(Document(resolved, display, kind, data, lines, root, repositories[root]))
    return documents, errors


# Data-flow rules whose findings inside a fetched third-party file are reported at your call site.
_FOLLOWED_INTO_DEPENDENCIES = frozenset({"AA001", "AA004"})


def _call_sites(analyses: dict[Path, Analysis]) -> dict[Path, list[tuple[Document, int]]]:
    sites: dict[Path, list[tuple[Document, int]]] = {}
    for analysis in analyses.values():
        for call in analysis.calls:
            line = call.origin.rpartition(":")[2]
            if line.isdigit():
                sites.setdefault(call.target, []).append((analysis.doc, int(line)))
    return sites


def _user_sites(path: Path, sites: dict[Path, list[tuple[Document, int]]], seen: frozenset[Path] = frozenset()
                ) -> list[tuple[Document, int]]:
    """The places in your own files from which a fetched file is (transitively) used."""
    out: list[tuple[Document, int]] = []
    for doc, line in sites.get(path, []):
        if not doc.remote:
            out.append((doc, line))
        elif doc.path not in seen:
            out += _user_sites(doc.path, sites, seen | {path})
    return out


def _rehome(findings: list[Finding], remote: Document, analyses: dict[Path, Analysis],
            by_display: dict[str, Document]) -> list[Finding]:
    """Report data flows found inside third-party code at the `uses:` line in your workflow that reaches it."""
    sites = _call_sites(analyses)
    out = []
    for finding in findings:
        if finding.severity < Severity.MEDIUM or not finding.flow:
            continue  # only real flows: a third-party file's own dormant patterns are not your problem
        targets: list[tuple[Document, int]] = []
        if finding.origins:
            display, _, line = finding.origins[0].rpartition(":")
            if display in by_display and line.isdigit():
                targets = [(by_display[display], int(line))]
        if not targets:
            targets = _user_sites(remote.path, sites)
        name = remote.display
        for doc, line in targets:
            text = doc.line(line)
            column = (text.find("uses:") + 6) if "uses:" in text else len(text) - len(text.lstrip()) + 1
            # `uses: owner/repo/...@main` from owner/repo itself is your own code, fetched at that ref
            own = bool(remote.repository and doc.repository and remote.repository.lower() == doc.repository.lower())
            inside = f"Inside `{name}` (this repository, at that ref)" if own else f"Inside the third-party `{name}`"
            out.append(replace(
                finding,
                location=Location(doc.display, line, max(column, 1)),
                snippet=doc.quote(line).rstrip(),
                message=f"{inside}: {finding.message}",
                details=[f"in {name}, line {finding.location.line}: {finding.snippet.strip()}", *finding.details],
            ))
    return out


def _correlate(finding: Finding, findings: list[Finding]) -> Finding:
    """Connect findings that form one attack chain across files.

    A cache restored by a release job (AA014) is only a theoretical risk on its own; it becomes a concrete path
    when the same repository has a way for outsiders to run code in a default-branch workflow (a critical AA001
    or AA002 finding) whose cache is writable, because that code can write the cache the release restores. On
    github.com `pull_request_target` and `issue_comment` runs get a read-only cache unless `cache-mode:` grants
    more, so most such entry points no longer qualify.
    """
    if finding.rule_id != "AA014" or "restores a cache" not in finding.message:
        return finding  # only a cache restore is poisoned through the entry point
    entry = next((f for f in sorted(findings, key=Finding.sort_key)
                  if f.rule_id in ("AA001", "AA002") and f.cache_writer and (f.severity is Severity.CRITICAL or (
                      f.severity is Severity.HIGH and LOW_VALUE_NOTE in f.details))), None)
    if entry is None:
        return finding
    where = f"{entry.location.path}:{entry.location.line}"
    return replace(
        finding,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        confidence_reason="",
        category=Category.DATA_FLOW,
        details=[*finding.details, f"entry point: {entry.rule_id} {entry.rule_name} at {where} lets outsiders run "
                                   "code on the default branch, where it can write this cache"],
        flow=[*(entry.flow[:1] or [f"{entry.rule_id} at {where}"]), f"code execution at {where}",
              "GitHub Actions cache (default branch scope)",
              f"restored by this release job (line {finding.location.line})"],
    )


def scan(targets: Iterable[Path | str], *, min_severity: Severity = Severity.LOW, ignore: Iterable[str] = (),
         excludes: Iterable[str] = (), options: Options | None = None,
         display_base: Path | None = None, repository: str | None = None,
         baseline: list[BaselineEntry] | None = None, include_baselined: bool = False,
         dependencies: DependencyResolver | None = None, suppressions: Iterable[Suppression] = (),
         scope: str = "workflows") -> ScanResult:
    """Scan files; with `dependencies`, third-party actions and reusable workflows they use are fetched too.

    `scope` is `workflows` (GitHub Actions workflows and actions), `code` (every other file: secrets, Python,
    shell, Dockerfiles) or `all`. `suppressions` (from a config file) hide a rule's findings in some files; they
    count as suppressed.
    """
    if scope not in SCOPES:
        raise ValueError(f"scope must be one of {', '.join(SCOPES)}")
    suppressions = list(suppressions)
    excludes = list(excludes)
    targets = [Path(t) for t in targets]

    def suppressed(finding: Finding) -> bool:
        doc = by_display.get(finding.location.path) or code_lines.get(finding.location.path)
        if doc is not None and _suppressed(doc, finding):
            return True
        path = doc.path if doc is not None else None
        return any(s.matches(finding.rule_id, path, finding.location.path) for s in suppressions)

    ignored = {rule_id.upper() for rule_id in ignore}
    code_lines: dict[str, _CodeLines] = {}
    if scope == "code":
        documents, errors = [], []
    else:
        documents, errors = load_documents(targets, excludes=excludes, display_base=display_base,
                                           repository=repository)
    by_display = {doc.display: doc for doc in documents}
    extra: list[Document] = []
    if dependencies is not None:
        extra = dependencies.collect(documents)
        options = replace(options or Options(), dependencies=dependencies)
    options = options or Options()

    findings: list[Finding] = []
    analyses = analyze_all(documents + extra, resolver=dependencies)
    own = {doc.path for doc in documents}
    for analysis in analyses.values():
        mine = analysis.doc.path in own
        for rule in RULES:
            if rule.info.id in ignored or (not mine and rule.info.id not in _FOLLOWED_INTO_DEPENDENCIES):
                continue
            try:
                found = list(rule.check(analysis, options))
            except Exception as exc:  # one bad file or rule must not hide every other result
                errors.append(f"{analysis.doc.display}: internal error in {rule.info.id}: "
                              f"{type(exc).__name__}: {exc}")
                continue
            findings += found if mine else _rehome(found, analysis.doc, analyses, by_display)

    result = ScanResult(files=sorted(by_display), errors=errors, documents=documents,
                        analyses=[a for a in analyses.values() if a.doc.path in own])
    if dependencies is not None:
        result.notes = list(dependencies.notes)
    if scope != "workflows":
        from .code import scan_code
        from .handoff import script_contexts

        contexts = script_contexts(result.analyses) if result.analyses else {}
        skip = [doc.path for doc in documents]
        if scope == "code":  # workflows have their own rules, even when they aren't being checked
            skip = [file for target in targets if target.exists() for file in discover(target)
                    if _looks_relevant(file.resolve())]
        code = scan_code(targets, display=_display, display_base=display_base, excludes=excludes, skip=skip,
                         contexts=contexts, ignored=ignored)
        findings += code.findings
        result.code_files = code.files
        result.languages = dict(code.languages)
        result.errors += code.errors
        result.notes += code.notes
        code_lines = {shown: _CodeLines(code.paths[shown], markers) for shown, markers in code.markers.items()}
    unsuppressed = [f for f in findings if not suppressed(f)]
    findings = [_correlate(f, unsuppressed) for f in findings]
    for finding in _dedupe(findings):
        if suppressed(finding):
            result.suppressed += 1
        elif finding.severity >= min_severity:
            result.findings.append(finding)
    result.findings.sort(key=Finding.sort_key)
    if baseline is not None:
        result.baseline = compare(result.findings, [e for e in baseline if e.severity >= min_severity])
        if not include_baselined:
            kept = [f for f in result.findings if f.status != "unchanged"]
            result.baselined = [f for f in result.findings if f.status == "unchanged"]
            result.hidden_baselined = len(result.baselined)
            result.findings = kept
    return result
