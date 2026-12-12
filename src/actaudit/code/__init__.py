"""Scanning the code of a repository (not its workflows): secrets in any file, and Python, shell and Dockerfile
analyses. Files are read and checked in worker processes when there are many; only findings come back."""

from __future__ import annotations

import os
import re
from collections import Counter
from collections.abc import Callable, Iterable
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path
from pickle import PicklingError

from ..models import Finding
from .rules import CODE_RULES, CodeRule, Context, check_file
from .sources import FileResult, SourceFile, discover, language_of, read_text

MAX_FILES = 50_000  # beyond this, the rest is skipped with a note: a monorepo that big wants --exclude
PARALLEL_FILES = 150
_MARKER = re.compile(r"actaudit:", re.IGNORECASE)

__all__ = ["CODE_RULES", "CodeRule", "CodeScan", "Context", "scan_code"]


@dataclass
class CodeScan:
    findings: list[Finding] = field(default_factory=list)
    files: list[str] = field(default_factory=list)  # display paths of the files checked
    languages: Counter = field(default_factory=Counter)
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    markers: dict[str, dict[int, str]] = field(default_factory=dict)  # display -> lines with `actaudit:` comments
    paths: dict[str, Path] = field(default_factory=dict)  # display -> file


def _check_one(path: Path, display: str, context: Context | None, ignored: frozenset[str]) -> FileResult | None:
    text = read_text(path)
    if text is None:
        return None
    language = language_of(path, text[:200].encode("utf-8", "replace"))
    source = SourceFile(path, display, language, text)
    result = FileResult(display, language)
    try:
        result.findings = check_file(source, context or Context(), ignored)
    except RecursionError:
        result.error = f"{display}: too deeply nested to analyse"
    except Exception as exc:  # one odd file must not hide every other result
        result.error = f"{display}: internal error: {type(exc).__name__}: {exc}"
    if "actaudit" in text:
        result.markers = {n: line for n, line in enumerate(source.lines, 1) if _MARKER.search(line)}
    export = getattr(source, "_python_export", None)
    if export is not None and (export.params or export.calls):
        result.export = export
        result.snippets = {item.hit.line: source.quote(item.hit.line).rstrip()
                           for hits in export.hits.values() for item in hits}
    return result


def _check_batch(batch: list[tuple[Path, str, Context | None]], ignored: frozenset[str]) -> list[FileResult | None]:
    return [_check_one(path, display, context, ignored) for path, display, context in batch]


def _run(work: list[tuple[Path, str, Context | None]], ignored: frozenset[str]) -> list[FileResult | None]:
    workers = min(os.cpu_count() or 1, 8)
    if len(work) >= PARALLEL_FILES and workers > 1 and os.environ.get("ACTAUDIT_SERIAL") != "1":
        size = max(16, len(work) // (workers * 8))
        batches = [work[i:i + size] for i in range(0, len(work), size)]
        try:
            with ProcessPoolExecutor(workers) as pool:
                return [r for chunk in pool.map(_check_batch, batches, [ignored] * len(batches)) for r in chunk]
        except (OSError, BrokenProcessPool, PicklingError, RuntimeError):
            pass  # no worker processes here (sandbox, frozen interpreter): check in this one
    return _check_batch(work, ignored)


def scan_code(targets: Iterable[Path], *, display: Callable[[Path, Path | None], str],
              display_base: Path | None = None, excludes: Iterable[str] = (), skip: Iterable[Path] = (),
              contexts: dict[Path, Context] | None = None, ignored: Iterable[str] = ()) -> CodeScan:
    """Check every source file under `targets`, except `skip` (workflows and actions, which have their own rules).

    `contexts` says, for scripts that workflows run, which of their inputs an outsider controls.
    """
    scan = CodeScan()
    excludes = list(excludes)
    skipped = {p.resolve() for p in skip}
    contexts = contexts or {}
    seen: set[Path] = set()
    work: list[tuple[Path, str, Context | None]] = []
    for target in targets:
        if not target.exists():
            continue  # the workflow scan reports it
        base = display_base or (target if target.is_dir() else None)
        for file in discover(target):
            resolved = file.resolve()
            if resolved in seen or resolved in skipped:
                continue
            seen.add(resolved)
            shown = display(resolved, base)
            if any(fnmatch(shown, pattern) for pattern in excludes):
                continue
            work.append((resolved, shown, contexts.get(resolved)))
    if len(work) > MAX_FILES:
        scan.notes.append(f"only the first {MAX_FILES} of {len(work)} files were checked; use --exclude to leave "
                          "out generated or vendored code")
        work = work[:MAX_FILES]
    results = _run(work, frozenset(i.upper() for i in ignored))
    for (path, shown, _), result in zip(work, results, strict=True):
        if result is None:
            continue
        scan.files.append(shown)
        scan.paths[shown] = path
        scan.languages[result.language] += 1
        scan.findings += result.findings
        if result.markers:
            scan.markers[shown] = result.markers
        if result.error:
            scan.errors.append(result.error)
    _merge_cross_file(scan, [r for r in results if r is not None and r.export is not None], ignored)
    return scan


def _merge_cross_file(scan: CodeScan, results: list[FileResult], ignored: Iterable[str]) -> None:
    """Add flows that cross files; each replaces the weaker finding the file alone gave at the same spot."""
    from .crossfile import link

    skip = {i.upper() for i in ignored}
    found = [f for f in link(results) if f.rule_id not in skip]
    if not found:
        return
    stronger = {(f.rule_id, f.location.path, f.location.line, f.location.column): f for f in found}
    kept = []
    for finding in scan.findings:
        key = (finding.rule_id, finding.location.path, finding.location.line, finding.location.column)
        other = stronger.get(key)
        if other is not None and other.severity <= finding.severity:
            del stronger[key]  # the file's own analysis already rates it as high
        if other is None or key not in stronger:
            kept.append(finding)
    scan.findings = kept + list(stronger.values())
