from __future__ import annotations

import re
from collections.abc import Iterator

from ..analysis import Analysis, Scope, shell_variables
from ..impact import job_impact
from ..models import Confidence, Finding, Severity
from ..taint import EMPTY, union
from ..workflow import Job, as_map, as_text
from ..yamlio import Document, locate, value_position
from .base import Options, Rule, RuleInfo

# Variables that make the next process load attacker-chosen code.
DANGEROUS_VARIABLES = frozenset({
    "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "DYLD_INSERT_LIBRARIES", "BASH_ENV", "ENV", "NODE_OPTIONS",
    "NODE_PATH", "PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME", "PERL5OPT", "PERL5LIB", "RUBYOPT", "RUBYLIB",
    "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "GIT_SSH_COMMAND", "GIT_ASKPASS", "GIT_EXEC_PATH",
    "PATH", "SHELLOPTS", "PS4", "PROMPT_COMMAND",
})
_FILE_WRITE = re.compile(r"\bGITHUB_(ENV|PATH)\b")
_FROM_FILE = re.compile(r"\bcat\s|\$\(\s*<|Get-Content\b|<\s*[\"']?[\w$./{}-]")


class EnvInjection(Rule):
    info = RuleInfo(
        id="AA004",
        name="env-injection",
        title="Untrusted data written to the job's environment",
        default_severity=Severity.HIGH,
        summary="Attacker-controlled data is written to `$GITHUB_ENV` / `$GITHUB_PATH`, sets a variable such as "
                "`NODE_OPTIONS` or `LD_PRELOAD`, or the deprecated `set-env` command is re-enabled.",
        hint="Don't write untrusted data to $GITHUB_ENV/$GITHUB_PATH; pass it to the steps that need it with `env:`.",
        description=(
            "Lines written to `$GITHUB_ENV` become environment variables for every later step. A value containing "
            "a newline can define *any* variable, including `BASH_ENV`, `NODE_OPTIONS` or `LD_PRELOAD`, which make "
            "the next shell, Node.js or dynamically linked program load attacker code; `$GITHUB_PATH` lets them "
            "put their own `git` or `npm` first on the PATH. Setting those variables directly from untrusted "
            "input has the same effect. `ACTIONS_ALLOW_UNSECURE_COMMANDS` re-enables the `::set-env::` and "
            "`::add-path::` log commands, so anything printed to the log (a PR title, test output) can do this."
        ),
        remediation=(
            "Pass untrusted values only to the steps that need them, with `env:`, and quote them when used. If a "
            "value must go to `$GITHUB_ENV`, validate it first (e.g. digits only) and use a random heredoc "
            "delimiter for multi-line values. Remove `ACTIONS_ALLOW_UNSECURE_COMMANDS`."
        ),
        references=(
            "https://docs.github.com/en/actions/writing-workflows/choosing-what-your-workflow-does/"
            "workflow-commands-for-github-actions",
        ),
    )

    def check(self, analysis: Analysis, options: Options) -> Iterator[Finding]:
        doc = analysis.doc
        if doc.kind == "workflow":
            yield from self._env_block(doc, doc.data.get("env"), analysis.base, analysis, None)
        for job in analysis.jobs:
            if not job.composite:
                yield from self._env_block(doc, job.node.get("env"), analysis.job_scope(job), analysis, job)
            for step in job.steps:
                scope = analysis.scope(step)
                yield from self._env_block(doc, step.node.get("env"), scope, analysis,
                                               None if job.composite else job)
                yield from self._file_writes(step, scope, analysis)

    def _env_block(self, doc: Document, env: object, scope: Scope, analysis: Analysis,
                   job: Job | None) -> Iterator[Finding]:
        for key, value in as_map(env).items():
            name = str(key)
            text = as_text(value) or ""
            if name.upper() == "ACTIONS_ALLOW_UNSECURE_COMMANDS" and text.strip().lower() in ("true", "1", "yes"):
                yield self.finding(
                    doc, value_position(env, key), Severity.HIGH,
                    "`ACTIONS_ALLOW_UNSECURE_COMMANDS` re-enables the `set-env` and `add-path` log commands, so "
                    "anything that reaches the build log can set environment variables or change PATH.",
                )
                continue
            if name.upper() not in DANGEROUS_VARIABLES:
                continue
            taints = scope.text(text)
            if not taints:
                continue
            exposures = self.exposures(taints, analysis, job)
            position = value_position(env, key)
            yield self.taint_finding(
                analysis, position, exposures,
                f"`{name}` is set from untrusted input; it controls what code the next process loads. "
                f"{exposures[0].reason}.",
                sink=f"environment variable `{name}` (line {position[0]})", job=job,
            )

    def _file_writes(self, step, scope: Scope, analysis: Analysis) -> Iterator[Finding]:
        run = step.run
        if not run:
            return
        doc = step.doc
        start = step.position("run")[0]
        workflow_run = analysis.triggers is not None and "workflow_run" in analysis.triggers \
            and not analysis.upstream_trusted
        for line in run.splitlines():
            target = _FILE_WRITE.search(line)
            if not target:
                continue
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            file_var = f"$GITHUB_{target.group(1)}"
            names = [n for n in shell_variables(line) if not n.upper().startswith("GITHUB_")]
            taints = union(scope.env.get(n.lower(), EMPTY) for n in names)
            where = locate(doc, start, stripped, 0, run.count("\n") + 3) or step.position("run")
            if taints:
                exposures = self.exposures(taints, analysis, None if step.job.composite else step.job, step)
                yield self.taint_finding(
                    analysis, where, exposures,
                    f"Untrusted data is written to {file_var}; a value with a newline in it can define any "
                    "environment variable (e.g. BASH_ENV or NODE_OPTIONS) for every later step. "
                    f"{exposures[0].reason}.",
                    sink=f"{file_var} (line {where[0]})", job=None if step.job.composite else step.job,
                )
            elif workflow_run and _FROM_FILE.search(line):
                yield self.finding(
                    doc, where, Severity.HIGH,
                    f"File contents are written to {file_var} in a `workflow_run` workflow. If the file came from "
                    "the triggering run's artifacts, a fork pull request controls it and can define any "
                    "environment variable for later steps.",
                    confidence=Confidence.MEDIUM, data_flow=True,
                    confidence_reason="actaudit can't see where the file comes from",
                    flow=["file contents (possibly from the triggering run's artifact)",
                          f"{file_var} (line {where[0]})"],
                    impact=job_impact(step.job) if not step.job.composite else [],
                )
