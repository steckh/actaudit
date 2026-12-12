"""Rule plumbing: metadata, options, and helpers for building findings."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

from ..analysis import Analysis, resolve_local
from ..expressions import find_expressions
from ..guards import OUTSIDER_EVENTS, SAME_REPO, gate
from ..impact import cache_writable, job_impact
from ..models import Category, Confidence, Finding, Location, Severity
from ..taint import FORK_RESTRICTED, Exposure, Taint, Trust, describe, flow_confidence, flow_path, rank
from ..workflow import Job, Step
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
    requires: str = ""  # a CLI flag the rule needs to run, e.g. "--resolve-remote"


@dataclass(frozen=True)
class Options:
    trusted_owners: frozenset[str] = field(default_factory=frozenset)
    dependencies: Any = None  # a resolve.DependencyResolver when --resolve-remote is used


class Rule:
    info: RuleInfo

    def check(self, analysis: Analysis, options: Options) -> Iterable[Finding]:
        raise NotImplementedError

    def finding(self, doc: Document, position: tuple[int, int], severity: Severity, message: str,
                details: Iterable[str] = (), *, confidence: Confidence = Confidence.HIGH,
                confidence_reason: str = "", data_flow: bool = False, flow: Iterable[str] = (),
                impact: Iterable[str] = (), origins: Iterable[str] = (), hint: str | None = None,
                cache_writer: bool = False) -> Finding:
        """Build a finding. `data_flow` marks findings about attacker-controlled data or code reaching something
        dangerous; they count as confirmed only when confidence is high and an attacker can reach them."""
        line, column = position
        if severity is Severity.INFO:
            category = Category.INFORMATIONAL
        elif not data_flow:
            category = Category.CONFIGURATION
        elif confidence is Confidence.HIGH and severity >= Severity.MEDIUM:
            category = Category.DATA_FLOW
        else:
            category = Category.POTENTIAL_DATA_FLOW
        return Finding(
            rule_id=self.info.id,
            rule_name=self.info.name,
            severity=severity,
            location=Location(doc.display, line, column),
            message=message,
            snippet=doc.quote(line).rstrip(),
            details=list(details),
            hint=hint or self.info.hint,
            confidence=confidence,
            category=category,
            flow=list(flow),
            impact=list(impact),
            confidence_reason=confidence_reason,
            origins=list(origins),
            cache_writer=cache_writer,
        )

    @staticmethod
    def exposures(taints: Iterable[Taint], analysis: Analysis, job: Job | None,
                  step: Step | None = None) -> list[Exposure]:
        """`rank(taints)`, adjusted for what keeps outsiders out of the job or step (see guards.py):

        * only the repository's own branches get through (a same-repository `if:`, a step that stops fork pull
          requests, a gating job): outsiders' input counts as a collaborator's, LOW;
        * a maintainer must act first (a permission check, a label, an allow-list): one level lower.
        """
        ranked = rank(taints, analysis.triggers)
        found = gate(analysis, job, step)
        if found is None or not any(e.taint.trust is Trust.EXTERNAL for e in ranked):
            return ranked
        adjusted = []
        for exposure in ranked:
            if exposure.taint.trust is not Trust.EXTERNAL:
                adjusted.append(exposure)
            elif found.kind == SAME_REPO:
                adjusted.append(Exposure(
                    min(exposure.severity, Severity.LOW),
                    f"Outsiders' pull requests don't reach it ({found.reason}), so it is set by someone with write "
                    "access", exposure.taint))
            else:
                adjusted.append(Exposure(
                    exposure.severity.lowered(),
                    f"{exposure.reason}, but only after a maintainer lets the run through ({found.reason})",
                    exposure.taint))
        return sorted(adjusted, key=lambda e: (-int(e.severity), e.taint.flow))

    def taint_finding(self, analysis: Analysis, position: tuple[int, int], exposures: list[Exposure],
                      message: str, sink: str, job: Job | None, details: Iterable[str] = ()) -> Finding:
        """A finding for attacker-controlled data reaching `sink`, with its path, confidence and impact."""
        top = exposures[0]
        confidence, reason = flow_confidence(top, analysis.triggers)
        reach = top.taint.events if top.taint.events is not None else (analysis.triggers or frozenset())
        if analysis.triggers is not None and top.taint.events is not None and not top.taint.bound:
            reach = reach & analysis.triggers
        fork_only = bool(reach) and reach <= FORK_RESTRICTED
        impact = job_impact(job, fork_restricted=fork_only) if job is not None and top.severity > Severity.LOW \
            else []
        outsiders = reach & OUTSIDER_EVENTS if reach else None
        writer = top.taint.trust is Trust.EXTERNAL and job is not None and bool(outsiders) and cache_writable(
            job, outsiders - ({"workflow_run"} if analysis.upstream_trusted else set()))
        return self.finding(
            analysis.doc, position, top.severity, message, [*describe(exposures), *details],
            confidence=confidence, confidence_reason=reason, data_flow=True,
            flow=[*flow_path(top.taint), sink], impact=impact, origins=list(top.taint.entries),
            cache_writer=writer,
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
_NOT_RUNNER_TEMP = r"(?![-\"'$]*\$\{?RUNNER_TEMP)"
# `node -e "..."`, `python -c "..."`: code given inline, not a file from the workspace.
_INLINE_CODE = r"(?!-[ecpr]\s|--eval\b|--print\b)"
# npm subcommands that only print or configure, and never run the package's scripts.
_NPM_INERT = r"(?!(?:root|view|info|show|config|get|set|prefix|bin|ls|list|outdated|whoami|ping|help|-v|--version)\b)"
# Where a command can start: `./x` there runs a file, elsewhere it is just an argument (`ls ./dir`).
_COMMAND_START = r"(?:^|[;&|(`{]|\b(?:then|do|else|sudo|exec|time|xargs|nohup|env))[ \t]*[\"']?"
# Everything stays on one line (`[ \t]`, not `\s`): `mv x .` at the end of a line is not `. next-line`.
WORKSPACE_EXEC = re.compile(
    rf"{_COMMAND_START}(?:\./[\w.-]|[\w.-]+/[\w./-]*\.(?:sh|bash|py|js|mjs|cjs|ts|rb|pl|ps1)\b)|"
    rf"(?:^|[ \t;&|(`])(?:(?:bash|sh|zsh|pwsh)[ \t]+{_NOT_RUNNER_TEMP}[\w./\"'-]|"
    rf"(?:python3?|node|ruby|perl|php|deno|bun)[ \t]+{_INLINE_CODE}{_NOT_RUNNER_TEMP}[\w./\"'-]|"
    rf"npm[ \t]+{_NPM_INERT}|npx[ \t]|yarn\b|pnpm\b|make\b|cmake\b|pip3?[ \t]+install|uv[ \t]+(?:run|sync|pip)|"
    rf"poetry[ \t]|source[ \t]+{_NOT_RUNNER_TEMP}|\.[ \t]+{_NOT_RUNNER_TEMP}[\w./\"']|"
    r"go[ \t]+(?:run|build|test|generate)|cargo[ \t]|mvn\b|gradle\b|gradlew\b|dotnet[ \t]|tox\b|pytest\b)",
    re.MULTILINE,
)
_COMMENT_LINE = re.compile(r"^[ \t]*#.*$", re.MULTILINE)
# `command -v node`, `which python3`, `type -P bash`: these look a program up without running it.
_LOOKUP = re.compile(r"(?<![^\s;&|(`])(?:command\s+-[vV]|which|type(?:\s+-[aftpP]+)?|hash)\s+[\w.+-]+")


def runs_workspace_code(step: Step) -> bool:
    """Whether the step runs code from the workspace (whatever was checked out there)."""
    ref = step.uses_ref
    if ref is not None and ref.kind == "local":
        if not ref.self_repository:
            return True  # `./action` is loaded from the workspace
        # `$/action` comes from the running commit, but its own steps may still run workspace code
        target = resolve_local(step.doc, ref.raw)
        return target is not None and _action_runs_workspace_code(str(target))
    return bool(step.run) and script_runs_workspace_code(step.run)


def script_runs_workspace_code(script: str) -> bool:
    return bool(WORKSPACE_EXEC.search(_LOOKUP.sub(" ", _COMMENT_LINE.sub("", script))))


@lru_cache(maxsize=256)
def _action_runs_workspace_code(path: str, depth: int = 0) -> bool:
    """Whether a composite action's steps run workspace code (read from disk; nested `$/` actions followed)."""
    from ..yamlio import LoadError, load_yaml

    try:
        data, _ = load_yaml(Path(path))
    except LoadError:
        return True  # unreadable: assume the worst
    runs = data.get("runs") if isinstance(data, dict) else None
    if not isinstance(runs, dict) or str(runs.get("using", "")).strip().lower() != "composite":
        return False  # a JavaScript or Docker action from the running commit
    for item in runs.get("steps") or []:
        if not isinstance(item, dict):
            continue
        run = item.get("run")
        if isinstance(run, str) and script_runs_workspace_code(run):
            return True
        uses = str(item.get("uses") or "").strip()
        if uses.startswith(("./", ".\\")) or uses == ".":
            return True
        if uses.startswith("$/") and depth < 4:
            root = Path(path).parent
            while root != root.parent and not (root / ".github").is_dir() and not (root / ".git").exists():
                root = root.parent
            nested = (root / uses[2:]).resolve()
            if not nested.is_relative_to(root.resolve()):
                continue  # `$/../x` must not reach outside the repository
            nested = next((nested / n for n in ("action.yml", "action.yaml") if (nested / n).is_file()), nested)
            if nested.is_file() and _action_runs_workspace_code(str(nested), depth + 1):
                return True
    return False
