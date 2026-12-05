"""Rule plumbing: metadata, options, and helpers for building findings."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any

from ..analysis import Analysis
from ..expressions import find_expressions
from ..models import Finding, Location, Severity
from ..workflow import Step
from ..yamlio import Document


@dataclass(frozen=True)
class RuleInfo:
    id: str
    name: str
    title: str
    default_severity: Severity
    summary: str  # one sentence: what the rule finds
    hint: str  # one sentence: the usual fix, shown under each finding
    description: str  # markdown: why it matters, how the attack works
    remediation: str  # markdown: how to fix it, with an example
    references: tuple[str, ...] = ()


@dataclass(frozen=True)
class Options:
    trusted_owners: frozenset[str] = field(default_factory=frozenset)


class Rule:
    info: RuleInfo

    def check(self, analysis: Analysis, options: Options) -> Iterable[Finding]:
        raise NotImplementedError

    def finding(self, doc: Document, position: tuple[int, int], severity: Severity, message: str,
                details: Iterable[str] = ()) -> Finding:
        line, column = position
        return Finding(
            rule_id=self.info.id,
            rule_name=self.info.name,
            severity=severity,
            location=Location(doc.display, line, column),
            message=message,
            snippet=doc.line(line).rstrip(),
            details=list(details),
            hint=self.info.hint,
        )


def expressions_in(key: Any, value: str) -> list[tuple[str, str]]:
    """(raw text, expression) pairs in a scalar. `if:` conditions may be written without `${{ }}`."""
    if key == "if" and "${{" not in value:
        stripped = value.strip()
        return [(stripped, stripped)] if stripped else []
    return [(e.raw, e.inner) for e in find_expressions(value)]


def conditions(analysis: Analysis) -> Iterator[tuple[Any, str, str]]:
    """Every job- and step-level `if:` as (mapping, key, text)."""
    for job in analysis.jobs:
        if isinstance(job.node.get("if"), str):
            yield job.node, "if", job.node["if"]
        for step in job.steps:
            if isinstance(step.node.get("if"), str):
                yield step.node, "if", step.node["if"]


# Commands that run code from the workspace, which a poisoned artifact may have overwritten.
WORKSPACE_EXEC = re.compile(
    r"(?:^|[\s;&|(`])(?:\./|(?:bash|sh|zsh|pwsh|python3?|node|ruby|perl|php|deno|bun)\s+(?![-\"'$]*\$\{?RUNNER_TEMP)"
    r"[\w./\"'-]|npm\s|npx\s|yarn\b|pnpm\b|make\b|cmake\b|pip3?\s+install|uv\s+(?:run|sync|pip)|poetry\s|"
    r"source\s|\.\s+[\w./]|go\s+(?:run|build|test|generate)|cargo\s|mvn\b|gradle\b|gradlew\b|dotnet\s|tox\b|pytest\b)",
    re.MULTILINE,
)


def runs_workspace_code(step: Step) -> bool:
    if step.uses_ref is not None and step.uses_ref.kind == "local":
        return True
    return bool(step.run and WORKSPACE_EXEC.search(step.run))
