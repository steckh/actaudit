"""Rules that need the third-party files fetched by `--resolve-remote` (and `--verify-pins`)."""

from __future__ import annotations

from collections.abc import Iterator

from ..analysis import Analysis
from ..models import Finding, Severity
from ..resolve import FULL_SHA, DependencyResolver
from ..workflow import parse_uses
from ..yamlio import Document
from .base import Options, Rule, RuleInfo
from .unpinned_uses import FIRST_PARTY_OWNERS

MAX_CHAIN = 4


def _mutable(uses: str) -> bool:
    ref = parse_uses(uses)
    if ref is None:
        return False
    if ref.kind == "docker":
        return "@sha256:" not in ref.raw.lower()
    return ref.kind == "remote" and not FULL_SHA.match(ref.ref or "")


def _chains(deps: DependencyResolver, doc: Document, depth: int, seen: set) -> Iterator[list[str]]:
    """Paths of `uses:` values from `doc` down to a mutable reference."""
    if depth > MAX_CHAIN or doc.path in seen:
        return
    seen = seen | {doc.path}
    for uses, _line in deps.uses_of(doc):
        if _mutable(uses):
            yield [uses]
            continue
        inner = deps.target(uses)
        if inner is not None:
            for chain in _chains(deps, inner, depth + 1, seen):
                yield [uses, *chain]


class MutableDependencyChain(Rule):
    info = RuleInfo(
        id="AA012",
        name="mutable-dependency-chain",
        title="Pinned action depends on a mutable reference",
        default_severity=Severity.MEDIUM,
        summary="An action or reusable workflow pinned to a commit SHA itself uses an action by tag or branch, so "
                "the pin doesn't freeze the code that runs (needs `--resolve-remote`).",
        hint="Ask the maintainer to pin their dependencies, or replace the action with one that does.",
        description=(
            "Pinning `uses: owner/action@<sha>` only freezes that action's own files. A composite action or "
            "reusable workflow can call other actions, and if it calls them by tag (`other/tool@v2`) or branch, "
            "whoever controls those can still change what runs in your workflow. Investigators traced the "
            "March 2025 tj-actions/changed-files compromise to this pattern: a tj-actions workflow ran another "
            "action that used `reviewdog/action-setup@v1`, and that tag had been repointed to malicious code.\n\n"
            "This rule needs `--resolve-remote`: actaudit downloads the action's `action.yml` (and, recursively, "
            "what it uses) to see its dependencies."
        ),
        remediation=(
            "* Prefer actions whose own `uses:` are pinned to full commit SHAs.\n"
            "* Report the mutable reference to the action's maintainer.\n"
            "* If the action is small, vendor it into your repository as a local action and pin its dependencies "
            "yourself."
        ),
        requires="--resolve-remote",
        references=(
            "https://www.cve.org/CVERecord?id=CVE-2025-30154",
            "https://docs.github.com/en/actions/security-for-github-actions/security-guides/"
            "security-hardening-for-github-actions#using-third-party-actions",
        ),
    )

    def check(self, analysis: Analysis, options: Options) -> Iterator[Finding]:
        deps = options.dependencies
        if not isinstance(deps, DependencyResolver):
            return
        doc = analysis.doc
        for uses, line in deps.uses_of(doc):
            ref = parse_uses(uses)
            if ref is None or ref.kind != "remote" or not FULL_SHA.match(ref.ref or ""):
                continue  # unpinned references are AA005's business
            target = deps.target(uses)
            if target is None:
                continue
            chains = list(_chains(deps, target, 1, set()))
            if not chains:
                continue
            first = chains[0]
            inner = parse_uses(first[-1])
            first_party = inner is not None and inner.owner.lower() in FIRST_PARTY_OWNERS
            severity = Severity.LOW if first_party and all(
                (p := parse_uses(c[-1])) is not None and p.owner.lower() in FIRST_PARTY_OWNERS for c in chains
            ) else Severity.MEDIUM
            route = " -> ".join([ref.name, *first])
            more = f" ({len(chains) - 1} more like it)" if len(chains) > 1 else ""
            text = doc.line(line)
            column = max(text.find(uses), text.find("uses:"), 0) + 1
            yield self.finding(
                doc, (line, column), severity,
                f"`{ref.name}` is pinned to a commit, but it runs `{first[-1]}`{more}, a mutable reference, so "
                "the pin doesn't freeze the code that runs here.",
                [f"dependency chain: {route}"],
            )


class PinCommentMismatch(Rule):
    info = RuleInfo(
        id="AA013",
        name="pin-comment-mismatch",
        title="Version comment doesn't match the pinned commit",
        default_severity=Severity.MEDIUM,
        summary="A `uses: owner/action@<sha> # vX.Y.Z` comment names a tag that doesn't point at that commit "
                "(needs `--verify-pins`).",
        hint="Re-pin to the SHA the tag points at (or fix the comment), and check where the pinned commit came from.",
        description=(
            "Reviewers read the comment, not the SHA. When `# v4.2.0` doesn't match the commit, either the "
            "comment went stale when someone bumped the SHA by hand, or the SHA isn't the release everyone thinks "
            "it is. GitHub serves commits from forks through the parent repository's URL, so a pull request can "
            "pin an \"impostor\" commit that was never part of the action's repository while keeping a reassuring "
            "comment.\n\n"
            "With `--verify-pins`, actaudit looks the tag up through the GitHub API (following annotated tags) "
            "and compares it with the pin. When they differ, it checks why: a pin that is another release of the "
            "action, or an older commit in the tag's history, is a stale comment (low); a commit that is neither, "
            "or doesn't exist, stays medium."
        ),
        requires="--verify-pins",
        remediation=(
            "Look up the commit the tag points at (`git ls-remote https://github.com/OWNER/REPO refs/tags/TAG`) "
            "and pin that, or correct the comment. Tools like Dependabot and Renovate keep SHA and comment in sync."
        ),
        references=(
            "https://docs.github.com/en/actions/security-for-github-actions/security-guides/"
            "security-hardening-for-github-actions#using-third-party-actions",
        ),
    )

    def check(self, analysis: Analysis, options: Options) -> Iterator[Finding]:
        deps = options.dependencies
        if not isinstance(deps, DependencyResolver) or not deps.verify_pins:
            return
        doc = analysis.doc
        for uses, line in deps.uses_of(doc):
            ref = parse_uses(uses)
            if ref is None or ref.kind != "remote" or not FULL_SHA.match(ref.ref or ""):
                continue
            check = deps.pin_check(ref, doc, line)
            if check is None or check.tag_sha == check.sha:
                continue
            text = doc.line(line)
            column = max(text.find("#", text.find(uses) + len(uses)), 0) + 1
            yield self.finding(doc, (line, column), *self._describe(check, ref.slug))

    @staticmethod
    def _describe(check, slug: str) -> tuple[Severity, str]:
        says = f"The comment says `{check.tag}`"
        if check.tag_sha is None:
            return Severity.MEDIUM, (f"{says}, but `{slug}` has no such tag or branch; the pinned commit "
                                     f"`{check.sha[:12]}` can't be matched to a release.")
        pin, now = f"`{check.sha[:12]}`", f"`{check.tag_sha[:12]}`"
        what = "branch" if check.kind == "branch" else "tag"
        if check.release:
            return Severity.LOW, (f"{says}, but the pin {pin} is release `{check.release}` of `{slug}`, and the "
                                  f"{what} `{check.tag}` now points at {now}. The pinned code is a real release; "
                                  "the comment is out of date.")
        if check.behind is not None:
            return Severity.LOW, (f"{says}, but the pin {pin} is an older commit from the history of `{check.tag}` "
                                  f"({check.behind} commits behind {now}). The comment is out of date.")
        if check.pin_missing:
            return Severity.MEDIUM, (f"{says}, but `{slug}` has no commit {pin}: the step fails as written, or the "
                                     f"commit was removed. `{check.tag}` points at {now}.")
        return Severity.MEDIUM, (f"{says}, which points at {now}, but the pin {pin} is neither a release of `{slug}` "
                                 f"nor part of the history of `{check.tag}`. Check where that commit came from: an "
                                 "impostor commit from a fork looks like this.")
