from __future__ import annotations

import re
from collections.abc import Iterator

from ..analysis import Analysis
from ..models import Finding, Severity
from ..workflow import UsesRef, parse_uses
from ..yamlio import Document
from .base import Options, Rule, RuleInfo

FIRST_PARTY_OWNERS = frozenset({"actions", "github"})

# Supply-chain incidents where a mutable tag was moved to malicious code.
KNOWN_INCIDENTS = {
    "tj-actions/changed-files": "CVE-2025-30066: in March 2025 its tags were repointed to a commit that dumped "
                                "CI secrets into build logs",
    "reviewdog/action-setup": "CVE-2025-30154: in March 2025 its v1 tag was repointed to a commit that dumped CI "
                              "secrets into build logs",
}

_FULL_SHA = re.compile(r"[0-9a-f]{40}")
_SHORT_SHA = re.compile(r"[0-9a-f]{7,39}")
_VERSION = re.compile(r"v?\d+(?:\.\d+)*(?:[-+.][0-9A-Za-z.-]+)?")


class UnpinnedUses(Rule):
    info = RuleInfo(
        id="AA005",
        name="unpinned-uses",
        title="Action or reusable workflow not pinned to a commit",
        default_severity=Severity.MEDIUM,
        summary="A `uses:` reference points at a tag or branch, which its owner (or whoever compromises them) can "
                "move to different code at any time.",
        hint="Pin to the full 40-character commit SHA and keep the version in a comment: `@<sha> # v7.0.1`.",
        description=(
            "Tags and branches are mutable. Whoever controls a third-party action, or steals a maintainer's "
            "token, can point `v4` at new code, and every workflow using `@v4` runs it on the next build, with "
            "access to that workflow's secrets. This is exactly how the tj-actions/changed-files compromise "
            "(CVE-2025-30066) leaked secrets from thousands of repositories. A full commit SHA can't be moved.\n\n"
            "Severity depends on who owns the action: third-party branches (`@main`) are high, third-party tags "
            "are medium, GitHub's own `actions/*` and `github/*` are informational (use `--trust-owner` to add "
            "your organization)."
        ),
        remediation=(
            "Pin every action to a full commit SHA and let Dependabot or Renovate keep the pins current:\n\n"
            "```yaml\n"
            "- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n"
            "```\n\n"
            "Pin Docker actions by digest (`docker://image@sha256:...`)."
        ),
        references=(
            "https://docs.github.com/en/actions/security-for-github-actions/security-guides/"
            "security-hardening-for-github-actions",
            "https://www.cve.org/CVERecord?id=CVE-2025-30066",
        ),
    )

    def check(self, analysis: Analysis, options: Options) -> Iterator[Finding]:
        doc = analysis.doc
        trusted = FIRST_PARTY_OWNERS | {o.lower() for o in options.trusted_owners}
        if doc.repository:
            trusted |= {doc.repository.split("/")[0].lower()}  # your own organization
        for job in analysis.jobs:
            if job.uses:
                yield from self._check(doc, job.uses, job.position("uses"), trusted, "reusable workflow")
            for step in job.steps:
                if step.uses:
                    yield from self._check(doc, step.uses, step.position("uses"), trusted, "action")

    def _check(self, doc: Document, raw: str, where: tuple[int, int], trusted: frozenset[str],
               what: str) -> Iterator[Finding]:
        ref = parse_uses(raw)
        if ref is None or ref.kind == "local":
            return
        if ref.kind == "docker":
            if "@sha256:" not in ref.raw.lower():
                yield self.finding(
                    doc, where, Severity.MEDIUM,
                    f"Docker image `{ref.raw[len('docker://'):]}` is pulled by tag; whoever can push to that tag "
                    "decides what runs here.",
                )
            return
        yield from self._remote(doc, ref, where, trusted, what)

    def _remote(self, doc: Document, ref: UsesRef, where: tuple[int, int], trusted: frozenset[str],
                what: str) -> Iterator[Finding]:
        pin = ref.ref or ""
        if _FULL_SHA.fullmatch(pin):
            return
        first_party = ref.owner.lower() in trusted
        incident = KNOWN_INCIDENTS.get(ref.slug)
        details = [f"known incident: {incident}"] if incident else []
        name = ref.name

        if not pin:
            severity, problem = Severity.HIGH, "has no version at all"
        elif _SHORT_SHA.fullmatch(pin):
            severity = Severity.LOW if first_party else Severity.MEDIUM
            problem = f"is pinned to an abbreviated SHA (`{pin}`), which can become ambiguous; use all 40 characters"
        elif _VERSION.fullmatch(pin):
            severity = Severity.INFO if first_party else Severity.MEDIUM
            problem = f"is pinned to the tag `{pin}`, which can be moved to different code"
        else:
            severity = Severity.LOW if first_party else Severity.HIGH
            problem = f"tracks the branch `{pin}`, so every new commit there runs in this workflow"
        if incident:
            severity = max(severity, Severity.HIGH)
        owner_note = "" if first_party else f" Anyone who controls `{ref.owner}` can change what runs here."
        yield self.finding(doc, where, severity, f"The {what} `{name}` {problem}.{owner_note}", details)
