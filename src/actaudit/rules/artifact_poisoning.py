from __future__ import annotations

import re
from collections.abc import Iterator

from ..analysis import Analysis
from ..models import Finding, Severity
from ..workflow import Step, as_text
from ..yamlio import locate
from .base import Options, Rule, RuleInfo, runs_workspace_code

_GH_RUN_DOWNLOAD = re.compile(r"\bgh\s+run\s+download\b")
_SCRIPT_DOWNLOAD = re.compile(r"listWorkflowRunArtifacts|downloadArtifact")
_TEMP = re.compile(r"runner\.temp|RUNNER_TEMP", re.IGNORECASE)
class ArtifactPoisoning(Rule):
    info = RuleInfo(
        id="AA003",
        name="artifact-poisoning",
        title="workflow_run consumes artifacts from an untrusted run",
        default_severity=Severity.HIGH,
        summary="A `workflow_run` workflow downloads artifacts produced by the run that triggered it, which a fork "
                "pull request may control.",
        hint="Download artifacts into `${{ runner.temp }}`, treat their contents as untrusted data, and validate "
             "them before use.",
        description=(
            "`workflow_run` is the recommended way to do privileged follow-up work for pull requests, but the "
            "triggering run may have been started by a fork, so every file it uploaded is attacker-controlled. "
            "Extracting such an artifact into the workspace lets it overwrite scripts, `package.json`, "
            "`.git/config` or other files that later steps execute; reading values from it (a PR number, a "
            "branch name) and using them in commands is an injection."
        ),
        remediation=(
            "Extract artifacts outside the workspace and validate every value before use:\n\n"
            "```yaml\n"
            "- uses: actions/download-artifact@<sha>\n"
            "  with:\n"
            "    name: pr\n"
            "    path: ${{ runner.temp }}/pr\n"
            "    run-id: ${{ github.event.workflow_run.id }}\n"
            "    github-token: ${{ github.token }}\n"
            "- run: |\n"
            '    pr=$(cat "$RUNNER_TEMP/pr/number")\n'
            '    [[ "$pr" =~ ^[0-9]+$ ]] || exit 1\n'
            "```"
        ),
        references=(
            "https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/",
        ),
    )

    def check(self, analysis: Analysis, options: Options) -> Iterator[Finding]:
        if analysis.triggers is None or "workflow_run" not in analysis.triggers:
            return
        doc = analysis.doc
        for job in analysis.jobs:
            for position, step in enumerate(job.steps):
                yield from self._check_step(doc, step, job.steps[position + 1:])

    def _check_step(self, doc, step: Step, later: list[Step]) -> Iterator[Finding]:
        hit = self._download(step)
        if hit is None:
            return
        where, how, path = hit
        executes = next((s for s in later if runs_workspace_code(s)), None)
        if path and _TEMP.search(path):
            severity = Severity.INFO
            note = "extracted under runner.temp, outside the workspace; still validate everything read from it"
        elif executes is not None:
            severity = Severity.HIGH
            note = (f"extracted into the workspace, and {executes.describe()} (line {executes.position()[0]}) runs "
                    "afterwards; the artifact can overwrite scripts or config it uses")
        else:
            severity = Severity.MEDIUM
            note = ("extracted into the workspace; no later step obviously runs workspace code, but every value "
                    "read from it is untrusted")
        yield self.finding(
            doc,
            where,
            severity,
            f"This step downloads artifacts from the triggering workflow run ({how}). That "
            "run may come from a fork pull request, so the files are attacker-controlled.",
            [note],
        )

    @staticmethod
    def _download(step: Step) -> tuple[tuple[int, int], str, str | None] | None:
        ref = step.uses_ref
        with_ = step.with_
        if ref is not None and ref.kind == "remote":
            if ref.slug == "actions/download-artifact" and "run-id" in with_:
                return step.position("uses"), "actions/download-artifact with run-id", as_text(with_.get("path"))
            if ref.slug == "dawidd6/action-download-artifact":
                return step.position("uses"), "dawidd6/action-download-artifact", as_text(with_.get("path"))
            if ref.slug == "actions/github-script":
                script = as_text(with_.get("script")) or ""
                if _SCRIPT_DOWNLOAD.search(script):
                    return step.position("uses"), "github-script artifact API", None
        run = step.run
        if run and (match := _GH_RUN_DOWNLOAD.search(run)):
            line = run[: match.start()].count("\n")
            text = run.splitlines()[line].strip()
            start = step.position("run")[0]
            where = locate(step.doc, start, text, 0, run.count("\n") + 3) or step.position("run")
            dest = re.search(r"(?:-D|--dir)\s+(\S+)", text)
            return where, "gh run download", dest.group(1) if dest else None
        return None
