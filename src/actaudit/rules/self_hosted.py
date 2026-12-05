from __future__ import annotations

from collections.abc import Iterator

from ..analysis import Analysis
from ..models import Finding, Severity
from ..workflow import Job, as_list, as_map, as_text
from ..yamlio import walk_strings
from .base import Options, Rule, RuleInfo

FORK_CODE_TRIGGERS = frozenset({"pull_request", "pull_request_review", "pull_request_review_comment"})


def _labels(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for s in (as_text(x) for x in as_list(value.get("labels")) or [value.get("labels")]) if s]
    return [s for s in (as_text(x) for x in as_list(value)) if s]


def _self_hosted(job: Job) -> bool:
    runs_on = job.node.get("runs-on")
    labels = [label.strip().lower() for label in _labels(runs_on)]
    if "self-hosted" in labels:
        return True
    if any("${{" in label and "matrix" in label for label in labels):
        matrix = as_map(job.node.get("strategy")).get("matrix")
        return any(v.strip().lower() == "self-hosted" for _, _, v, _ in walk_strings(matrix))
    return False


class SelfHostedRunner(Rule):
    info = RuleInfo(
        id="AA008",
        name="self-hosted-runner",
        title="Pull request code runs on a self-hosted runner",
        default_severity=Severity.MEDIUM,
        summary="A job triggered by pull requests runs on a self-hosted runner, where code from a fork may run on "
                "your own machine.",
        hint="Use GitHub-hosted runners for pull requests, or ephemeral, isolated self-hosted runners.",
        description=(
            "On a public repository, any fork pull request can run code on the runners its workflows use (subject "
            "only to the approval setting for outside contributors). GitHub-hosted runners are thrown away after "
            "each job; self-hosted runners usually aren't, so an attacker can leave a backdoor that steals secrets "
            "from later, privileged jobs, or reach your internal network from the runner's host."
        ),
        remediation=(
            "Run pull request jobs on GitHub-hosted runners. If you need self-hosted hardware, use ephemeral "
            "runners (`--ephemeral`, e.g. via Actions Runner Controller), isolate them from internal networks, put "
            "them in a runner group restricted to trusted workflows, and require approval for all outside "
            "contributors."
        ),
        references=(
            "https://docs.github.com/en/actions/hosting-your-own-runners/managing-self-hosted-runners/"
            "about-self-hosted-runners",
        ),
    )

    def check(self, analysis: Analysis, options: Options) -> Iterator[Finding]:
        triggers = analysis.triggers
        if triggers is None or not (exposed := triggers & FORK_CODE_TRIGGERS):
            return
        for job in analysis.jobs:
            if job.composite or not _self_hosted(job):
                continue
            events = ", ".join(f"`{e}`" for e in sorted(exposed))
            yield self.finding(
                analysis.doc, job.position("runs-on"), Severity.MEDIUM,
                f"Job `{job.id}` runs on a self-hosted runner and is triggered by {events}. If this repository "
                "is public, a fork pull request can run code on that machine and persist there between jobs.",
            )
