"""Accuracy benchmark: score actaudit against annotated fixtures.

A fixture is a workflow or action file whose comments state exactly what actaudit must report::

    # rules: AA001, AA004          (optional) only these rules are scored for this file
    ...
      run: echo "${{ github.event.issue.title }}"   # expect: AA001/critical

`# expect: RULE[/severity]` on a line means a finding of that rule (and severity, when given) must be
reported on that line; several expectations can share a line, separated by commas. `# expect-line: N RULE[/sev]`
places an expectation on line N when the line itself can't hold a comment.

Every finding in scope must be expected and every expectation must be found. Unexpected findings are false
positives, missing ones false negatives, a right rule with the wrong severity is a severity error, and a
(file, rule) pair with no expectations and no findings is a true negative.

Run `python -m actaudit.benchmark` to print the per-rule table for the fixtures under `tests/fixtures`.
"""

from __future__ import annotations

import argparse
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from .models import Finding, Severity
from .rules import ALL_RULES
from .scanner import scan

_EXPECT = re.compile(r"(?:#|//)\s*expect:\s*([A-Za-z0-9/,\s-]+?)\s*$")
_EXPECT_LINE = re.compile(r"(?:#|//)\s*expect-line:\s*(\d+)\s+([A-Za-z0-9/,\s-]+?)\s*$")
_RULES = re.compile(r"^\s*#\s*rules:\s*(.+?)\s*$")
_ALL_RULES = frozenset(rule.info.id for rule in ALL_RULES if not rule.info.requires)  # offline rules
START_MARKER = "<!-- benchmark:start -->"
END_MARKER = "<!-- benchmark:end -->"


@dataclass(frozen=True)
class Expectation:
    path: str
    line: int
    rule_id: str
    severity: Severity | None


@dataclass
class FileSpec:
    path: str
    rules: frozenset[str]
    expectations: list[Expectation] = field(default_factory=list)


@dataclass
class CaseResult:
    name: str
    files: list[FileSpec]
    true_positives: list[tuple[Expectation, Finding]] = field(default_factory=list)
    false_negatives: list[Expectation] = field(default_factory=list)
    false_positives: list[Finding] = field(default_factory=list)
    severity_errors: list[tuple[Expectation, Finding]] = field(default_factory=list)
    true_negatives: list[tuple[str, str]] = field(default_factory=list)  # (path, rule_id)

    @property
    def passed(self) -> bool:
        return not (self.false_negatives or self.false_positives or self.severity_errors)

    def problems(self) -> list[str]:
        out = [f"missed {e.rule_id}/{e.severity.label if e.severity else '*'} at {e.path}:{e.line}"
               for e in self.false_negatives]
        out += [f"unexpected {f.rule_id}/{f.severity.label} at {f.location.path}:{f.location.line}: {f.message}"
                for f in self.false_positives]
        out += [f"{e.rule_id} at {e.path}:{e.line} rated {f.severity.label}, expected {e.severity.label}"
                for e, f in self.severity_errors if e.severity is not None]
        return out


def _rule_id(token: str) -> str:
    token = token.strip()
    for rule in ALL_RULES:
        if token.upper() == rule.info.id or token.lower() == rule.info.name:
            return rule.info.id
    raise ValueError(f"unknown rule {token!r} in fixture annotation")


def _parse_items(text: str, path: str, line: int) -> list[Expectation]:
    items = []
    for item in filter(None, (part.strip() for part in text.split(","))):
        rule, _, severity = item.partition("/")
        items.append(Expectation(path, line, _rule_id(rule), Severity.parse(severity) if severity else None))
    return items


def parse_fixture(file: Path, display: str) -> FileSpec:
    rules = _ALL_RULES
    expectations: list[Expectation] = []
    for number, text in enumerate(file.read_text(encoding="utf-8").splitlines(), start=1):
        if match := _RULES.match(text):
            rules = frozenset(_rule_id(token) for token in match.group(1).split(","))
        if match := _EXPECT_LINE.search(text):
            expectations += _parse_items(match.group(2), display, int(match.group(1)))
        elif match := _EXPECT.search(text):
            expectations += _parse_items(match.group(1), display, number)
    return FileSpec(display, rules, expectations)


def fixture_cases(root: Path) -> list[Path]:
    """Each top-level `.yml` file, or each directory (a small repository), under the category folders."""
    cases = []
    for category in sorted(p for p in root.iterdir() if p.is_dir() and not p.name.startswith(("_", "."))):
        for entry in sorted(category.iterdir()):
            if entry.is_dir() or entry.suffix in (".yml", ".yaml"):
                cases.append(entry)
    return cases


def run_case(case: Path) -> CaseResult:
    base = case if case.is_dir() else case.parent
    result = scan([case], display_base=base, min_severity=Severity.INFO, scope="all")
    if result.errors:
        raise RuntimeError(f"{case}: scan errors: {result.errors}")
    files = [parse_fixture(base / name, name) for name in [*result.files, *result.code_files]]
    outcome = CaseResult(case.relative_to(case.parent.parent).as_posix(), files)
    scope = {spec.path: spec.rules for spec in files}

    remaining = [f for f in result.findings if f.rule_id in scope.get(f.location.path, _ALL_RULES)]
    for spec in files:
        for expectation in spec.expectations:
            match = next((f for f in remaining if f.rule_id == expectation.rule_id and
                          f.location.path == expectation.path and f.location.line == expectation.line and
                          expectation.severity in (None, f.severity)), None)
            if match is None:
                match = next((f for f in remaining if f.rule_id == expectation.rule_id and
                              f.location.path == expectation.path and f.location.line == expectation.line), None)
                if match is not None:
                    outcome.severity_errors.append((expectation, match))
                    remaining.remove(match)
                    continue
                outcome.false_negatives.append(expectation)
                continue
            remaining.remove(match)
            outcome.true_positives.append((expectation, match))
    outcome.false_positives = remaining

    for spec in files:
        for rule_id in sorted(spec.rules):
            expected = any(e.rule_id == rule_id for e in spec.expectations)
            reported = any(f.rule_id == rule_id and f.location.path == spec.path for f in result.findings)
            if not expected and not reported:
                outcome.true_negatives.append((spec.path, rule_id))
    return outcome


@dataclass
class Score:
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0
    severity_errors: int = 0

    @property
    def precision(self) -> float | None:
        found = self.tp + self.severity_errors + self.fp
        return (self.tp + self.severity_errors) / found if found else None

    @property
    def recall(self) -> float | None:
        wanted = self.tp + self.severity_errors + self.fn
        return (self.tp + self.severity_errors) / wanted if wanted else None


def score(results: list[CaseResult]) -> dict[str, Score]:
    table: dict[str, Score] = defaultdict(Score)
    for result in results:
        for expectation, _ in result.true_positives:
            table[expectation.rule_id].tp += 1
        for expectation, _ in result.severity_errors:
            table[expectation.rule_id].severity_errors += 1
        for expectation in result.false_negatives:
            table[expectation.rule_id].fn += 1
        for finding in result.false_positives:
            table[finding.rule_id].fp += 1
        for _, rule_id in result.true_negatives:
            table[rule_id].tn += 1
    return dict(table)


def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.0%}"


def render_markdown(results: list[CaseResult]) -> str:
    table = score(results)
    names = {rule.info.id: rule.info.name for rule in ALL_RULES}
    categories = Counter(r.name.split("/")[0] for r in results)
    lines = [
        "| Rule | True pos. | False pos. | False neg. | True neg. | Wrong severity | Precision | Recall |",
        "|------|----------:|-----------:|-----------:|----------:|---------------:|----------:|-------:|",
    ]
    total = Score()
    for rule_id in sorted(table):
        s = table[rule_id]
        for name in ("tp", "fp", "fn", "tn", "severity_errors"):
            setattr(total, name, getattr(total, name) + getattr(s, name))
        lines.append(f"| {rule_id} `{names.get(rule_id, '?')}` | {s.tp} | {s.fp} | {s.fn} | {s.tn} | "
                     f"{s.severity_errors} | {_pct(s.precision)} | {_pct(s.recall)} |")
    lines.append(f"| **All rules** | **{total.tp}** | **{total.fp}** | **{total.fn}** | **{total.tn}** | "
                 f"**{total.severity_errors}** | **{_pct(total.precision)}** | **{_pct(total.recall)}** |")
    summary = ", ".join(f"{count} {name}" for name, count in sorted(categories.items()))
    passed = sum(r.passed for r in results)
    return f"{len(results)} fixture cases ({summary}); {passed} match their annotations exactly.\n\n" + \
        "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m actaudit.benchmark", description=__doc__.splitlines()[0])
    parser.add_argument("root", nargs="?", default="tests/fixtures", type=Path, help="fixture directory")
    parser.add_argument("-v", "--verbose", action="store_true", help="list every failing case")
    parser.add_argument("--write", metavar="FILE", type=Path,
                        help="replace the table between the benchmark markers in FILE (e.g. docs/benchmark.md)")
    args = parser.parse_args(argv)
    results = [run_case(case) for case in fixture_cases(args.root)]
    table = render_markdown(results)
    sys.stdout.write(table)
    if args.write:
        text = args.write.read_text(encoding="utf-8")
        start, end = text.find(START_MARKER), text.find(END_MARKER)
        if start < 0 or end < start:
            parser.error(f"{args.write} has no {START_MARKER} ... {END_MARKER} section")
        text = text[: start + len(START_MARKER)] + "\n" + table + text[end:]
        args.write.write_text(text, encoding="utf-8")
    failing = [r for r in results if not r.passed]
    if args.verbose:
        for result in failing:
            print(f"\n{result.name}:")
            for problem in result.problems():
                print(f"  - {problem}")
    return 1 if failing else 0


if __name__ == "__main__":
    raise SystemExit(main())
