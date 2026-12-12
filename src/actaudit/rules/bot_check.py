from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from ..analysis import Analysis
from ..guards import same_repo_guard
from ..models import Finding, Severity
from ..workflow import Job
from ..yamlio import locate_in
from .base import Options, Rule, RuleInfo

PRIVILEGED_TRIGGERS = frozenset({"pull_request_target", "workflow_run"})
_ACTOR_CHECK = re.compile(
    r"github\.(?:actor|triggering_actor)\s*==\s*'[^']*\[bot\]'"
    r"|'[^']*\[bot\]'\s*==\s*github\.(?:actor|triggering_actor)"
    r"|(?:contains|startsWith|endsWith)\(\s*github\.(?:actor|triggering_actor)\s*,\s*'[^']*(?:bot|dependabot)[^']*'",
    re.IGNORECASE,
)



def _conditions(job: Job) -> Iterator[tuple[Any, str, str]]:
    if isinstance(job.node.get("if"), str):
        yield job.node, "if", job.node["if"]
    for step in job.steps:
        if isinstance(step.node.get("if"), str):
            yield step.node, "if", step.node["if"]


class SpoofableBotCheck(Rule):
    info = RuleInfo(
        id="AA011",
        name="spoofable-bot-check",
        title="Bot check relies on github.actor",
        default_severity=Severity.HIGH,
        summary="A privileged workflow trusts `github.actor == 'dependabot[bot]'` (or similar), which an attacker "
                "can satisfy on their own pull request.",
        hint="Check the PR author instead: `github.event.pull_request.user.login == 'dependabot[bot]'`.",
        description=(
            "`github.actor` is whoever caused the *latest* event, not who wrote the pull request. An attacker can "
            "open a PR from a fork and then get a bot (for example Dependabot, by asking it to rebase a branch in "
            "their fork) to perform the next action, so the privileged workflow runs with `github.actor` set to "
            "the bot and the check passes for attacker code. Auto-merge and auto-approve workflows built on this "
            "check can be tricked into merging malicious changes."
        ),
        remediation=(
            "Use the identity of the pull request author, and for Dependabot read the update metadata:\n\n"
            "```yaml\n"
            "if: github.event.pull_request.user.login == 'dependabot[bot]'\n"
            "steps:\n"
            "  - uses: dependabot/fetch-metadata@<sha>\n"
            "```"
        ),
        references=("https://www.synacktiv.com/publications/github-actions-exploitation-dependabot",),
    )

    def check(self, analysis: Analysis, options: Options) -> Iterator[Finding]:
        triggers = analysis.triggers
        if triggers is None or not (exposed := triggers & PRIVILEGED_TRIGGERS):
            return
        events = ", ".join(f"`{e}`" for e in sorted(exposed))
        for job in analysis.jobs:
            for parent, key, text in _conditions(job):
                match = _ACTOR_CHECK.search(text)
                if not match:
                    continue
                if same_repo_guard(job.condition, text, triggers=triggers):
                    continue  # fork pull requests never reach it, whoever the actor is
                yield self.finding(
                    analysis.doc, locate_in(analysis.doc, parent, key, match.group()), Severity.HIGH,
                    f"This {events} workflow decides whether to trust the event with `{match.group()}`. "
                    "`github.actor` is whoever triggered the latest event, which an attacker can arrange to be a bot "
                    "on their own pull request.",
                )
