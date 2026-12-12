"""AA014: release jobs that restore GitHub Actions caches another workflow could have poisoned."""

from __future__ import annotations

import re
from collections.abc import Iterator

from ..analysis import Analysis
from ..guards import SAME_REPO, gate
from ..impact import READ_ONLY_CACHE_EVENTS, cache_mode
from ..models import Confidence, Finding, Severity
from ..workflow import Job, Step, as_map, as_text
from ..yamlio import value_position
from .base import Options, Rule, RuleInfo

# Steps that restore a cache: (action slug, `with:` key that must be truthy, or None if it always caches).
_CACHE_ACTIONS: dict[str, str | None] = {
    "actions/cache": None,
    "actions/cache/restore": None,
    "swatinem/rust-cache": None,
    "hendrikmuhs/ccache-action": None,
    "actions/setup-node": "cache",
    "actions/setup-python": "cache",
    "actions/setup-java": "cache",
    "actions/setup-dotnet": "cache",
    "astral-sh/setup-uv": "enable-cache",
}
# Actions that cache unless told not to: (input, value of that input that turns caching off).
_DEFAULT_ON: dict[str, tuple[str, bool]] = {
    "actions/setup-go": ("cache", False),  # since v4
    "gradle/actions/setup-gradle": ("cache-disabled", True),
}

# Steps that publish something other people will run.
_PUBLISH_ACTIONS = {
    "pypa/gh-action-pypi-publish", "softprops/action-gh-release", "goreleaser/goreleaser-action",
    "docker/build-push-action", "actions/attest-build-provenance", "actions/attest", "ncipollo/release-action",
    "changesets/action", "rubygems/release-gem", "jreleaser/release-action",
}
_PUBLISH_COMMAND = re.compile(
    r"\b(?:npm|pnpm|yarn)\s+publish\b|\btwine\s+upload\b|\b(?:uv|poetry|hatch|flit)\s+publish\b|"
    r"\bcargo\s+publish\b|\bdocker\s+(?:image\s+)?push\b|\bgh\s+release\s+(?:create|upload)\b|"
    r"\bgoreleaser\s+release\b|\bmvn\b[^\n]*\bdeploy\b|\bgradlew?\b[^\n]*\bpublish\b|\bgem\s+push\b|"
    r"\bdotnet\s+nuget\s+push\b|\bvsce\s+publish\b"
)


def _truthy(value: object) -> bool:
    text = (as_text(value) or "").strip().lower()
    return bool(text) and text not in ("false", "0", "no", "off", "none", "''", '""')


def cache_step(step: Step) -> str | None:
    """A description of the cache this step restores, or None."""
    ref = step.uses_ref
    if ref is None or ref.kind != "remote":
        return None
    name = ref.name
    if name in _CACHE_ACTIONS:
        key = _CACHE_ACTIONS[name]
        if key is None:
            return f"`{name}`"
        if _truthy(step.with_.get(key)):
            return f"`{name}` with `{key}: {as_text(step.with_.get(key))}`"
        return None
    if name in _DEFAULT_ON:
        key, off = _DEFAULT_ON[name]
        value = step.with_.get(key)
        if value is None or _truthy(value) != off:
            return f"`{name}` (caches by default)"
    return None


def publish_step(step: Step) -> str | None:
    ref = step.uses_ref
    if ref is not None and ref.kind == "remote" and ref.name in _PUBLISH_ACTIONS:
        return f"`{ref.name}`"
    if step.run and (match := _PUBLISH_COMMAND.search(step.run)):
        return f"`{match.group(0)}`"
    return None


def _can_publish(permissions: object) -> bool:
    """Whether a token with these `permissions:` can publish: create releases, push packages or sign."""
    if permissions is None:
        return True  # the repository default, which may be write-all
    if isinstance(permissions, str):
        return permissions.strip().lower() == "write-all"
    if isinstance(permissions, dict):
        return any(str(permissions.get(scope, "")).strip().lower() == "write"
                   for scope in ("contents", "packages", "id-token", "attestations", "deployments"))
    return False


def _is_release_workflow(analysis: Analysis, job: Job) -> bool:
    permissions = job.node.get("permissions", analysis.doc.data.get("permissions"))
    if isinstance(permissions, dict) and str(permissions.get("id-token", "")).lower() == "write":
        return True
    triggers = analysis.triggers or frozenset()
    on = as_map(analysis.doc.data.get("on"))
    released = "release" in triggers or as_map(on.get("push")).get("tags") is not None
    # A test job that also runs for tags but has a read-only token ships nothing.
    return released and _can_publish(permissions)


class CachePoisoning(Rule):
    info = RuleInfo(
        id="AA014",
        name="cache-poisoning",
        title="Release job restores a shared cache",
        default_severity=Severity.MEDIUM,
        summary="A job that publishes releases restores a GitHub Actions cache, which code running in other "
                "workflows on the default branch can overwrite; or `cache-mode: write` re-enables cache writes "
                "for events anyone can trigger.",
        hint="Don't restore caches in jobs that build or publish releases; build releases from a clean state.",
        description=(
            "GitHub Actions caches are scoped by branch: everything that runs on the default branch reads and "
            "writes the same cache entries, and other branches fall back to them. Security research has shown "
            "that code running in a job can save cache entries even when the workflow never uses a cache action "
            "itself. So if *any* workflow on the default branch can be made to run attacker code (a "
            "`pull_request_target` or `issue_comment` workflow that builds a pull request, or a template "
            "injection), the attacker can plant a poisoned dependency cache that a later release job restores "
            "and ships.\n\n"
            "Since June 2026 github.com gives runs of events anyone can trigger (`pull_request_target`, "
            "`issue_comment`, `workflow_run` after a fork's run) a read-only cache unless the workflow declares "
            "`cache-mode: write`, which closes the most common way in; actaudit takes this into account and "
            "reports that declaration. GitHub Enterprise Server may not have this protection.\n\n"
            "actaudit reports cache restores in jobs that publish (package registries, container pushes, GitHub "
            "releases, provenance attestations) or run on `release` / tag pushes. When the same scan finds a "
            "way for an outsider to run code in a default-branch workflow, the finding is raised to high and "
            "points at it."
        ),
        remediation=(
            "* Remove caching from release and publishing jobs (`cache:` inputs, `actions/cache`, "
            "`setup-go` without `cache: false`), or set `cache-mode: none` on them; release builds should be "
            "reproducible from a clean state.\n"
            "* Don't set `cache-mode: write` in workflows outsiders can trigger (`pull_request_target`, "
            "`issue_comment`, ...): on github.com their cache is read-only by default.\n"
            "* Fix every way an outsider can run code on the default branch (AA001, AA002).\n"
            "* If you must cache, use a key that only the release workflow writes and verify what you restore."
        ),
        references=(
            "https://docs.github.com/en/actions/reference/workflows-and-actions/dependency-caching",
            "https://adnanthekhan.com/2024/05/06/the-monsters-in-your-build-cache-github-actions-cache-poisoning/",
        ),
    )

    def check(self, analysis: Analysis, options: Options) -> Iterator[Finding]:
        doc = analysis.doc
        if doc.kind != "workflow":
            return
        yield from self._write_mode(analysis)
        for job in analysis.jobs:
            if cache_mode(job) in ("none", "write-only"):
                continue  # it never restores anything
            caches = [(s, d) for s in job.steps if (d := cache_step(s))]
            if not caches:
                continue
            publishes = next((d for s in job.steps if (d := publish_step(s))), None)
            if publishes is None and not _is_release_workflow(analysis, job):
                continue
            step, description = caches[0]
            why = f"it publishes with {publishes}" if publishes else "it runs for releases or has `id-token: write`"
            yield self.finding(
                doc, step.position("uses"), Severity.MEDIUM,
                f"This job restores a cache ({description}) and {why}. Cache entries are shared with every "
                "workflow on the default branch, so code running in any of them can poison what this release "
                "is built from.",
                [f"also restores: {d}" for _, d in caches[1:3]],
                confidence=Confidence.MEDIUM,
                confidence_reason="it depends on whether another workflow lets outsiders run code on the default "
                                  "branch",
            )

    def _write_mode(self, analysis: Analysis) -> Iterator[Finding]:
        """`cache-mode: write` in a workflow outsiders can trigger: it undoes GitHub's read-only default."""
        risky = (analysis.triggers or frozenset()) & READ_ONLY_CACHE_EVENTS
        if analysis.upstream_trusted:
            risky -= {"workflow_run"}
        if not risky:
            return
        events = ", ".join(f"`{e}`" for e in sorted(risky))

        def open_to_outsiders(jobs: list[Job]) -> bool:
            for job in jobs:
                found = gate(analysis, job)
                if found is None or found.kind != SAME_REPO:
                    return True
            return False

        inheriting = [job for job in analysis.jobs if job.node.get("cache-mode") is None]
        places = [(analysis.doc.data, "the workflow", inheriting)] + [
            (job.node, f"job `{job.id}`", [job]) for job in analysis.jobs]
        for node, where, jobs in places:
            mode = str(node.get("cache-mode", "")).strip().lower() if isinstance(node, dict) else ""
            if mode not in ("write", "write-only") or not open_to_outsiders(jobs):
                continue  # only the repository's own branches run it
            yield self.finding(
                analysis.doc, value_position(node, "cache-mode"), Severity.MEDIUM,
                f"`cache-mode: {mode}` lets {where} save to the default branch's cache when {events} runs it. "
                "GitHub makes the cache read-only for these events because anyone can trigger them; code that "
                "runs here (a dependency, a build of a pull request) can plant entries that release and other "
                "default-branch jobs restore.",
                ["remove `cache-mode:` (read-only is the default for these events) or set `cache-mode: read`"],
                confidence=Confidence.MEDIUM,
                confidence_reason="it is exploitable when this job runs code an outsider controls",
                hint="Don't grant cache writes to workflows outsiders can trigger; keep the read-only default.",
            )
