"""Finds workflow files, runs the analysis and the rules, and applies suppressions and filters."""

from __future__ import annotations

import os
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path

from .analysis import analyze_all
from .models import Finding, Severity
from .rules import RULES, Options
from .yamlio import ACTION_FILENAMES, Document, LoadError, classify, load_yaml

SKIP_DIRS = frozenset({
    ".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".nox", ".mypy_cache", ".pytest_cache",
    ".ruff_cache", "site-packages", "dist", "build", ".next", "vendor",
})
_REMOTE_URL = re.compile(r"url\s*=\s*\S*github\.com[:/]([\w.-]+)/([\w.-]+?)(?:\.git)?/?\s*$", re.MULTILINE)
_SUPPRESS = re.compile(r"#\s*actaudit:\s*ignore(?:\[([^\]]*)\])?", re.IGNORECASE)


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    files: list[str] = field(default_factory=list)  # display paths of analyzed workflow/action files
    errors: list[str] = field(default_factory=list)
    suppressed: int = 0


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


def _display(path: Path, base: Path | None) -> str:
    for anchor in (base, Path.cwd()):
        if anchor is None:
            continue
        try:
            return path.relative_to(anchor.resolve()).as_posix()
        except ValueError:
            continue
    return path.as_posix()


def _looks_relevant(path: Path) -> bool:
    parts = [p.lower() for p in path.parts]
    return path.name.lower() in ACTION_FILENAMES or (len(parts) >= 2 and parts[-2:-1] == ["workflows"])


def _suppressed(doc: Document, finding: Finding) -> bool:
    line = finding.location.line
    for number, own_line in ((line, True), (line - 1, False)):
        text = doc.line(number)
        match = _SUPPRESS.search(text)
        if not match or (not own_line and not text.strip().startswith("#")):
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


def load_documents(targets: Iterable[Path], *, excludes: Iterable[str] = (), display_base: Path | None = None,
                   repository: str | None = None) -> tuple[list[Document], list[str]]:
    documents: list[Document] = []
    repositories: dict[Path, str | None] = {}
    errors: list[str] = []
    seen: set[Path] = set()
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
            try:
                data, lines = load_yaml(resolved)
            except LoadError as exc:
                if _looks_relevant(resolved) or target.is_file():
                    errors.append(f"{display}: {exc}")
                continue
            kind = classify(resolved, data)
            if kind is None:
                continue
            root = find_repo_root(resolved.parent)
            if root not in repositories:
                repositories[root] = repository or git_repository(root)
            documents.append(Document(resolved, display, kind, data, lines, root, repositories[root]))
    return documents, errors


def scan(targets: Iterable[Path | str], *, min_severity: Severity = Severity.LOW, ignore: Iterable[str] = (),
         excludes: Iterable[str] = (), options: Options | None = None,
         display_base: Path | None = None, repository: str | None = None) -> ScanResult:
    options = options or Options()
    ignored = {rule_id.upper() for rule_id in ignore}
    documents, errors = load_documents([Path(t) for t in targets], excludes=excludes, display_base=display_base,
                                       repository=repository)
    by_display = {doc.display: doc for doc in documents}

    findings: list[Finding] = []
    for analysis in analyze_all(documents).values():
        for rule in RULES:
            if rule.info.id in ignored:
                continue
            try:
                findings.extend(rule.check(analysis, options))
            except Exception as exc:  # one bad file or rule must not hide every other result
                errors.append(f"{analysis.doc.display}: internal error in {rule.info.id}: "
                              f"{type(exc).__name__}: {exc}")

    result = ScanResult(files=sorted(by_display), errors=errors)
    for finding in _dedupe(findings):
        doc = by_display.get(finding.location.path)
        if doc is not None and _suppressed(doc, finding):
            result.suppressed += 1
        elif finding.severity >= min_severity:
            result.findings.append(finding)
    result.findings.sort(key=Finding.sort_key)
    return result
