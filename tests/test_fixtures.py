"""Every annotated fixture under tests/fixtures must produce exactly the findings its comments describe."""

from __future__ import annotations

import pytest

from actaudit.benchmark import fixture_cases, render_markdown, run_case

from .conftest import REPO_ROOT

FIXTURES = REPO_ROOT / "tests" / "fixtures"
CASES = fixture_cases(FIXTURES)


def test_fixture_corpus_is_present():
    categories = {case.parent.name for case in CASES}
    assert categories == {"vulnerable", "safe", "edge-cases", "code"}
    assert len(CASES) >= 60


@pytest.mark.parametrize("case", CASES, ids=lambda p: f"{p.parent.name}/{p.name}")
def test_fixture(case):
    result = run_case(case)
    assert result.passed, "\n".join(result.problems())


def test_benchmark_doc_is_up_to_date():
    """docs/benchmark.md embeds the scoring table; regenerate it with `python -m actaudit.benchmark --write`."""
    table = render_markdown([run_case(case) for case in CASES])
    doc = (REPO_ROOT / "docs" / "benchmark.md").read_text(encoding="utf-8")
    assert table in doc
