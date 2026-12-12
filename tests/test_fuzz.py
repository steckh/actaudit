"""Fuzz tests: random and mutated input must never crash actaudit.

Workflow files are attacker-influenced input (a pull request can add one), so every parser has to fail safely:
an unparsable expression is skipped, an invalid file becomes a reported error, and nothing raises.
Seeds are fixed, so failures reproduce. Set ACTAUDIT_FUZZ=N to multiply the iterations for a deeper local run.
"""

from __future__ import annotations

import contextlib
import itertools
import os
import random
import shutil
from pathlib import Path

import pytest

from actaudit.expressions import (
    ExpressionError,
    expression_paths,
    expression_taint,
    find_expressions,
    parse,
    tokenize,
    try_parse,
)
from actaudit.fix import plan_fixes, pwsh_contexts, sh_contexts
from actaudit.models import Severity
from actaudit.scanner import scan
from actaudit.yamlio import LoadError, load_yaml

from .conftest import REPO_ROOT

SCALE = int(os.environ.get("ACTAUDIT_FUZZ", "1"))
FIXTURES = sorted((REPO_ROOT / "tests" / "fixtures").rglob("*.yml"))

EXPRESSION_PIECES = [
    "github", "event", "issue", "title", "pull_request", "head", "ref", "inputs", "env", "secrets", "steps",
    "needs", "matrix", "outputs", ".", "[", "]", "(", ")", "'", "''", '"', "*", "!", "==", "!=", "<", ">=", "&&",
    "||", ",", " ", "  ", "0", "1.5", "-2", "0x1F", "true", "null", "contains", "format", "toJSON", "fromJSON",
    "startsWith", "join", "${{", "}}", "{", "}", "\\", "\n", "é", "\x00", "📦",
]
SCRIPT_PIECES = [
    "echo ", "'", '"', "`", "$(", ")", "${", "}", "<<EOF\n", "<<-'EOF'\n", "EOF\n", "\\", "\n", ";", "|", "&&",
    "#", " ", "cat ", "$VAR", "${{ github.event.issue.title }}", "${{ inputs.x }}", "@'", "'@", '@"', '"@', "{",
    "$env:X", "[", "]", "case x in", "esac", "(", "printf '%s' ",
]
JUNK_VALUES = ["", "[]", "{}", "null", "123", "true", "'", '"', "- x", "${{ github.event.issue.title }}",
               "${{", "}}", "|", ">", "*anchor", "&anchor x", "!!binary x", "? x", "%", "@", "x: y: z"]


def _random_text(rng: random.Random, pieces: list[str], length: int) -> str:
    return "".join(rng.choice(pieces) for _ in range(rng.randint(0, length)))


def test_expression_parsing_never_crashes():
    rng = random.Random(1)
    for _ in range(3000 * SCALE):
        text = _random_text(rng, EXPRESSION_PIECES, 14)
        with contextlib.suppress(ExpressionError):  # the documented way to reject input
            parse(text)
        with contextlib.suppress(ExpressionError):
            tokenize(text)
        try_parse(text)  # never raises
        expression_paths(text)
        expression_taint(text, lambda path: frozenset({path[0]}))
        for found in find_expressions(f"run: {text} ${{{{ {text} }}}} {text}"):
            assert found.raw.startswith("${{")


def test_embedded_expressions_are_found_in_order():
    rng = random.Random(2)
    for _ in range(2000 * SCALE):
        text = _random_text(rng, EXPRESSION_PIECES, 20)
        spans = find_expressions(text)
        positions = [(s.start, s.end) for s in spans]
        assert positions == sorted(positions)
        assert all(text[s.start:s.end] == s.raw for s in spans)
        assert all(a[1] <= b[0] for a, b in itertools.pairwise(positions))  # no overlaps


def test_shell_context_analysis_never_crashes():
    rng = random.Random(3)
    for _ in range(1500 * SCALE):
        script = _random_text(rng, SCRIPT_PIECES, 25)
        spans = find_expressions(script)
        assert len(sh_contexts(script, spans)) == len(spans)
        assert len(pwsh_contexts(script, spans)) == len(spans)


def _mutate(rng: random.Random, text: str) -> str:
    lines = text.splitlines()
    for _ in range(rng.randint(1, 4)):
        if not lines:
            break
        i = rng.randrange(len(lines))
        choice = rng.randrange(6)
        if choice == 0:
            del lines[i]
        elif choice == 1:
            lines.insert(i, lines[i])
        elif choice == 2 and ":" in lines[i]:
            key, _, _ = lines[i].partition(":")
            lines[i] = f"{key}: {rng.choice(JUNK_VALUES)}"
        elif choice == 3:
            lines[i] = " " * rng.randint(0, 3) + lines[i]  # break or shift the indentation
        elif choice == 4:
            lines = lines[: i + 1]  # truncated file
        else:
            other = rng.randrange(len(lines))
            lines[i], lines[other] = lines[other], lines[i]
    return "\n".join(lines) + "\n"


@pytest.mark.parametrize("seed", range(4))
def test_mutated_workflows_never_crash_the_scanner_or_fix(tmp_path: Path, seed: int):
    rng = random.Random(100 + seed)
    for n in range(40 * SCALE):
        source = rng.choice(FIXTURES)
        root = tmp_path / f"case{n}"
        workflows = root / ".github" / "workflows"
        workflows.mkdir(parents=True)
        mutated = _mutate(rng, source.read_text(encoding="utf-8"))
        (workflows / "wf.yml").write_text(mutated, encoding="utf-8")
        try:
            result = scan([root], min_severity=Severity.INFO, display_base=root)
            for finding in result.findings:
                assert finding.location.line >= 1 and finding.location.column >= 1
            fixes = plan_fixes([root])
            for plan in fixes.changed:  # anything fix would write must still be valid YAML
                check = tmp_path / "check.yml"
                check.write_text(plan.new_text, encoding="utf-8")
                load_yaml(check)
        except LoadError:
            raise
        except Exception as exc:  # pragma: no cover - only reached on a bug
            keep = tmp_path / "crash.yml"
            shutil.copy(workflows / "wf.yml", keep)
            raise AssertionError(f"crash on a mutation of {source.name} (seed {seed}, case {n}): {exc!r}\n"
                                 f"{mutated}") from exc
