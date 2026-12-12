from __future__ import annotations

import re
from collections.abc import Iterator

from ..analysis import Analysis
from ..guards import SAME_REPO, gate
from ..impact import job_impact
from ..models import Confidence, Finding, Severity
from ..workflow import Step, as_text
from ..yamlio import locate
from .base import Options, Rule, RuleInfo, runs_workspace_code

_GH_RUN_DOWNLOAD = re.compile(r"\bgh\s+run\s+download\b")
_SCRIPT_DOWNLOAD = re.compile(r"listWorkflowRunArtifacts|downloadArtifact")
_TEMP = re.compile(r"runner\.temp|RUNNER_TEMP", re.IGNORECASE)
_LINE_END = re.compile(r"(?<!\\)\n")  # a newline that doesn't continue the command
# `/tmp/x`, `~/x`, `C:\x`, and `../x`: the checkout is the workspace itself, so its parent is outside it.
_ABSOLUTE = re.compile(r"[\"']?(?:/|~|[A-Za-z]:[\\/]|\.\.[\\/])")
_WORKSPACE = re.compile(r"github\.workspace|GITHUB_WORKSPACE|/home/runner/work|/__w/", re.IGNORECASE)


# Directories that tools read without being told to: an artifact extracted there acts like one in the root.
_IMPLICIT_DIRS = frozenset({".git", ".github", "node_modules", ".venv", "venv", "vendor", ".cargo", ".yarn",
                            ".pnpm-store", ".gradle", ".mvn", "bin", "scripts"})
_WORKSPACE_PREFIX = re.compile(r"^(?:\$\{\{\s*github\.workspace\s*\}\}|\$\{?GITHUB_WORKSPACE\}?)(?:/|$)",
                               re.IGNORECASE)


def _subdirectory(path: str | None) -> str | None:
    """The workspace subdirectory an artifact is extracted into; None for the workspace root (or unknown)."""
    if not path:
        return None
    text = _WORKSPACE_PREFIX.sub("", path.strip().strip("\"'"))
    parts = [p for p in text.replace("\\", "/").split("/") if p not in ("", ".")]
    if not parts or "${{" in text or "$" in parts[0] or ".." in parts:
        return None
    if parts[0].lower() in _IMPLICIT_DIRS:
        return None
    return "/".join(parts)


def _uses_directory(step: Step, subdir: str) -> bool:
    """Does the step refer to `subdir` (in its script, working directory or a local action path)?"""
    top = subdir.split("/")[0]
    mention = re.compile(rf"(?<![\w.-]){re.escape(top)}(?![\w-])")
    texts = [step.run or "", as_text(step.node.get("working-directory")) or "", step.uses or ""]
    return any(mention.search(text) for text in texts)


def _outside_workspace(path: str) -> bool:
    """`runner.temp`, or a path such as `/tmp/x` or `../x` that isn't under the workspace."""
    if _TEMP.search(path):
        return True
    return bool(_ABSOLUTE.match(path.strip())) and not _WORKSPACE.search(path)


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
        if analysis.upstream_trusted:
            return  # the workflows it listens to never run for fork pull requests
        doc = analysis.doc
        for job in analysis.jobs:
            for position, step in enumerate(job.steps):
                yield from self._check_step(doc, step, job.steps[position + 1:], analysis)

    def _check_step(self, doc, step: Step, later: list[Step], analysis: Analysis) -> Iterator[Finding]:
        hit = self._download(step)
        if hit is None:
            return
        found = gate(analysis, None if step.job.composite else step.job, step)
        if found is not None and found.kind == SAME_REPO:
            return  # only runs that follow this repository's own branches get here
        where, how, path = hit
        subdir = _subdirectory(path)
        if subdir is None:  # the workspace root: it can replace anything a later step runs
            executes = next((s for s in later if runs_workspace_code(s)), None)
            into = "into the workspace"
        else:  # only files under `subdir` can be replaced
            executes = next((s for s in later if runs_workspace_code(s) and _uses_directory(s, subdir)), None)
            into = f"into `{subdir}/` in the workspace"
        if path and _outside_workspace(path):
            severity = Severity.INFO
            where_to = "under runner.temp" if _TEMP.search(path) else f"to `{path.strip()}`"
            note = f"extracted {where_to}, outside the workspace; still validate everything read from it"
        elif executes is not None:
            severity = Severity.HIGH if found is None else Severity.MEDIUM
            note = (f"extracted {into}, and {executes.describe()} (line {executes.position()[0]}) runs "
                    "afterwards; the artifact can overwrite scripts or config it uses")
        else:
            severity = Severity.MEDIUM
            nothing = ("no later step obviously runs workspace code" if subdir is None else
                       f"no later step obviously runs code from `{subdir}/`")
            note = f"extracted {into}; {nothing}, but every value read from it is untrusted"
        sink = (f"{executes.describe()} (line {executes.position()[0]})" if executes is not None and
                severity is Severity.HIGH else "steps that read the extracted files")
        yield self.finding(
            doc,
            where,
            severity,
            f"This step downloads artifacts from the triggering workflow run ({how}). That "
            "run may come from a fork pull request, so the files are attacker-controlled.",
            [note, *([f"mitigation: an outsider can't start it alone: {found.reason}"] if found else [])],
            confidence=Confidence.MEDIUM, data_flow=True,
            confidence_reason="whether a fork can trigger the upstream workflow isn't visible from this file",
            flow=["artifact from the triggering workflow run", f"extracted at line {where[0]}", sink],
            impact=job_impact(step.job) if not step.job.composite and severity > Severity.INFO else [],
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
            command = _LINE_END.split(run[match.start():], maxsplit=1)[0]  # with its `\` continuation lines
            dest = re.search(r"(?:-D|--dir)[\s=]+([^\s\\]+)", command)
            return where, "gh run download", dest.group(1) if dest else None
        return None
