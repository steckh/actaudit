from __future__ import annotations

import re
from collections.abc import Callable, Iterator

from ..analysis import Analysis
from ..models import Confidence, Finding, Severity
from ..workflow import Job, UsesRef, parse_uses
from ..yamlio import Document, value_position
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
# `v4`, `v1.2.3`, `1.0.0-rc.1`, `v1_5`. Not `v2.x`: that naming is a branch convention for a release line.
_VERSION = re.compile(r"v?\d+(?:[._]\d+)*(?:[-+][0-9A-Za-z.-]+)?")
_BRANCH = re.compile(
    r"(?:main|master|develop(?:ment)?|dev|trunk|next|nightly|canary|edge|unstable|head|.+/.+|.+\.[xX*]|.+-dev)",
    re.IGNORECASE,
)


def ref_name_kind(ref: str) -> str | None:
    """What a mutable ref's name suggests: 'tag', 'branch', or None when the name doesn't say."""
    if _VERSION.fullmatch(ref):
        return "tag"
    if _BRANCH.fullmatch(ref):
        return "branch"
    return None


def image_namespace(image: str) -> tuple[str | None, str | None]:
    """(registry, namespace) of a container image reference; (None, None) for Docker Official Images.

    `node:22` and `library/node` -> (None, None); `bitnami/redis` -> (None, "bitnami");
    `ghcr.io/acme/app:1` -> ("ghcr.io", "acme"); `mcr.microsoft.com/dotnet/sdk` -> ("mcr.microsoft.com", "dotnet").
    """
    name = image.split("@", 1)[0]
    parts = name.split("/")
    registry = None
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        registry = parts.pop(0).lower()
        if registry in ("docker.io", "index.docker.io", "registry-1.docker.io"):
            registry = None
    if len(parts) == 1 or (registry is None and parts[0] == "library"):
        return (registry, None) if registry else (None, None)
    return registry, parts[0]


class UnpinnedUses(Rule):
    info = RuleInfo(
        id="AA005",
        name="unpinned-uses",
        title="Action or reusable workflow not pinned to a commit",
        default_severity=Severity.MEDIUM,
        summary="A `uses:` reference points at a tag or branch, which its owner (or whoever compromises them) can "
                "move to different code at any time.",
        hint="Pin to the full 40-character commit SHA and keep the version in a comment: `@<sha> # <version>`.",
        description=(
            "Tags and branches are mutable. Whoever controls a third-party action, or steals a maintainer's "
            "token, can point `v4` at new code, and every workflow using `@v4` runs it on the next build, with "
            "access to that workflow's secrets. This is exactly how the tj-actions/changed-files compromise "
            "(CVE-2025-30066) leaked secrets from thousands of repositories. A full commit SHA can't be moved.\n\n"
            "Severity depends on who owns the action: third-party branches (`@main`) are high, third-party tags "
            "are medium, GitHub's own `actions/*` and `github/*` are informational (use `--trust-owner` to add "
            "your organization). A name alone doesn't always say whether it is a tag or a branch (`v2.x` is usually "
            "a branch); with `--verify-pins`, actaudit asks the GitHub API."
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
        lookup = getattr(options.dependencies, "ref_kind", None)  # set by --verify-pins
        for job in analysis.jobs:
            if job.uses:
                yield from self._check(doc, job.uses, job.position("uses"), trusted, "reusable workflow", lookup)
            for step in job.steps:
                if step.uses:
                    yield from self._check(doc, step.uses, step.position("uses"), trusted, "action", lookup)
            if not job.composite:
                yield from self._images(doc, job, trusted)

    def _images(self, doc: Document, job: Job, trusted: frozenset[str]) -> Iterator[Finding]:
        """`container:` and `services:` images pulled by a mutable tag."""
        places: list[tuple[str, dict, object]] = []  # (what, parent mapping, key)
        container = job.node.get("container")
        if isinstance(container, str):
            places.append(("job container", job.node, "container"))
        elif isinstance(container, dict) and isinstance(container.get("image"), str):
            places.append(("job container", container, "image"))
        services = job.node.get("services")
        for name, spec in (services.items() if isinstance(services, dict) else ()):
            if isinstance(spec, str):
                places.append((f"service `{name}`", services, name))
            elif isinstance(spec, dict) and isinstance(spec.get("image"), str):
                places.append((f"service `{name}`", spec, "image"))
        for what, parent, key in places:
            image = str(parent[key]).strip()
            if not image or "${{" in image or "@sha256:" in image.lower():
                continue
            registry, namespace = image_namespace(image)
            official = registry is None and namespace is None
            own = namespace is not None and namespace.lower() in trusted
            severity = Severity.LOW if official or own else Severity.MEDIUM
            if official:
                whose = "a Docker Official Image"
            elif own:
                whose = "your own image"
            else:
                whose = f"published by `{namespace or registry}`"
            yield self.finding(
                doc, value_position(parent, key), severity,
                f"The {what} image `{image}` ({whose}) is pulled by tag, so it can change between runs; pin it "
                "by digest (`image@sha256:...`).",
            )

    def _check(self, doc: Document, raw: str, where: tuple[int, int], trusted: frozenset[str],
               what: str, lookup: Callable[[UsesRef], str | None] | None) -> Iterator[Finding]:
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
        yield from self._remote(doc, ref, where, trusted, what, lookup)

    def _remote(self, doc: Document, ref: UsesRef, where: tuple[int, int], trusted: frozenset[str],
                what: str, lookup: Callable[[UsesRef], str | None] | None) -> Iterator[Finding]:
        pin = ref.ref or ""
        if _FULL_SHA.fullmatch(pin):
            return
        first_party = ref.owner.lower() in trusted
        incident = KNOWN_INCIDENTS.get(ref.slug)
        details = [f"known incident: {incident}"] if incident else []
        name = ref.name
        target = ref.raw.rsplit("@", 1)[0]
        hint = (f"Pin to the full 40-character SHA of a release and keep its version in a comment: "
                f"`{target}@<sha> # <version>`.")
        confidence, reason = Confidence.HIGH, ""

        verified = lookup(ref) if lookup is not None and pin and not _SHORT_SHA.fullmatch(pin) else None
        kind = verified or ref_name_kind(pin)
        checked = " (checked with the GitHub API)" if verified else ""
        if not pin:
            severity, problem = Severity.HIGH, "has no version at all"
        elif _SHORT_SHA.fullmatch(pin):
            severity = Severity.LOW if first_party else Severity.MEDIUM
            problem = f"is pinned to an abbreviated SHA (`{pin}`), which can become ambiguous; use all 40 characters"
            hint = f"Use the full 40-character SHA that `{pin}` abbreviates."
        elif kind == "tag":
            severity = Severity.INFO if first_party else Severity.MEDIUM
            problem = f"is pinned to the tag `{pin}`{checked}, which can be moved to different code"
            hint = f"Pin to the commit `{pin}` points at and keep the tag in a comment: `{target}@<sha> # {pin}`."
        elif kind == "branch":
            severity = Severity.LOW if first_party else Severity.HIGH
            problem = f"tracks the branch `{pin}`{checked}, so every new commit there runs in this workflow"
        elif kind == "missing":
            severity = Severity.LOW if first_party else Severity.MEDIUM
            problem = (f"names `{pin}`, which is neither a tag nor a branch{checked}; whoever controls the "
                       "repository can create it and decide what runs")
        else:
            severity = Severity.LOW if first_party else Severity.HIGH
            problem = (f"tracks `{pin}`, which isn't a version number and is probably a branch, so new commits "
                       "there would run in this workflow")
            confidence = Confidence.MEDIUM
            reason = f"the name doesn't say whether `{pin}` is a branch or a tag; --verify-pins looks it up"
        if incident:
            severity = max(severity, Severity.HIGH)
        owner_note = "" if first_party else f" Anyone who controls `{ref.owner}` can change what runs here."
        yield self.finding(doc, where, severity, f"The {what} `{name}` {problem}.{owner_note}", details,
                           confidence=confidence, confidence_reason=reason, hint=hint)
