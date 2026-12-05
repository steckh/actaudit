from __future__ import annotations

from collections.abc import Iterator

from ..analysis import Analysis
from ..models import Finding, Severity
from ..taint import ANYONE_PRIVILEGED
from ..workflow import as_text
from ..yamlio import value_position
from .base import Options, Rule, RuleInfo


def _write_all(value: object) -> bool:
    return (as_text(value) or "").strip().lower() == "write-all"


class ExcessivePermissions(Rule):
    info = RuleInfo(
        id="AA006",
        name="excessive-permissions",
        title="GITHUB_TOKEN permissions are broader than needed",
        default_severity=Severity.MEDIUM,
        summary="The workflow grants `write-all`, or never sets `permissions:` and so depends on the repository's "
                "default token permissions.",
        hint="Add `permissions: {}` (or `contents: read`) at the top and grant writes per job, only where needed.",
        description=(
            "Every job gets a GITHUB_TOKEN. Its permissions limit the damage when something else goes wrong: an "
            "injection, a compromised action, a malicious dependency. `write-all` lets that code push commits, "
            "create releases and edit workflows. Without a `permissions:` block the token gets the repository or "
            "organization default, which is read/write for many older repositories, and silently changes if an "
            "admin changes that setting. Missing permissions are rated higher in workflows that anyone can trigger."
        ),
        remediation=(
            "Deny everything at the workflow level and grant what each job needs:\n\n"
            "```yaml\n"
            "permissions: {}\n"
            "jobs:\n"
            "  label:\n"
            "    permissions:\n"
            "      issues: write\n"
            "```"
        ),
        references=(
            "https://docs.github.com/en/actions/writing-workflows/choosing-what-your-workflow-does/"
            "controlling-permissions-for-github_token",
        ),
    )

    def check(self, analysis: Analysis, options: Options) -> Iterator[Finding]:
        doc = analysis.doc
        if doc.kind != "workflow":
            return
        data = doc.data
        if "permissions" in data and _write_all(data["permissions"]):
            yield self.finding(
                doc, value_position(data, "permissions"), Severity.HIGH,
                "`permissions: write-all` gives every job in this workflow a token that can push code, create "
                "releases and change workflows.",
            )
        for job in analysis.jobs:
            if "permissions" in job.node and _write_all(job.node["permissions"]):
                yield self.finding(
                    doc, job.position("permissions"), Severity.HIGH,
                    f"Job `{job.id}` uses `permissions: write-all`; grant only the scopes it needs.",
                )

        if "permissions" in data or analysis.own_triggers == frozenset({"workflow_call"}):
            return  # reusable workflows get their caller's permissions
        missing = [job for job in analysis.jobs if "permissions" not in job.node]
        if not missing:
            return
        exposed = (analysis.triggers or frozenset()) & ANYONE_PRIVILEGED
        severity = Severity.MEDIUM if exposed else Severity.LOW
        names = ", ".join(f"`{job.id}`" for job in missing[:5])
        if len(missing) > 5:
            names += f" and {len(missing) - 5} more"
        why = (f" Anyone can trigger this workflow via {', '.join(f'`{e}`' for e in sorted(exposed))}."
               if exposed else "")
        yield self.finding(
            doc, missing[0].position(), severity,
            f"No `permissions:` block for {names}, so the token gets the repository default, which may include "
            f"write access.{why}",
        )
