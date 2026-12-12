"""Where attacker-controlled data comes from, and how dangerous it is given a workflow's triggers."""

from __future__ import annotations

import enum
from collections.abc import Iterable
from dataclasses import dataclass, replace

from .models import Confidence, Severity


class Trust(enum.Enum):
    EXTERNAL = "external"  # anyone with a GitHub account
    COLLABORATOR = "collaborator"  # someone allowed to trigger the workflow by hand or via the API
    CALLER = "caller"  # whatever workflow calls this reusable workflow / composite action


@dataclass(frozen=True)
class Taint:
    source: str  # where the value originates, e.g. "github.event.issue.title"
    description: str  # human wording, e.g. "issue title"
    trust: Trust
    events: frozenset[str] | None = None  # events that populate the source; None = not event-specific
    via: tuple[str, ...] = ()  # how it travelled, e.g. ("env.TITLE", "steps.meta.outputs.title")
    bound: bool = False  # events were already narrowed to a real caller's triggers
    entries: tuple[str, ...] = ()  # call sites crossed into callees, innermost last (matched on return)
    inferred: bool = False  # part of the flow was inferred from shell script text, not workflow structure

    def through(self, hop: str, inferred: bool = False) -> Taint:
        taint = replace(self, inferred=True) if inferred and not self.inferred else self
        if hop in taint.via or len(taint.via) >= 8:
            return taint
        return replace(taint, via=(*taint.via, hop))

    def enter(self, origin: str) -> Taint:
        """Cross into a callee at the call site `origin` (e.g. "ci.yml:12")."""
        return replace(self, entries=(*self.entries, origin))

    def leave(self, origin: str) -> Taint | None:
        """Return from a callee to the call site `origin`; None if the taint entered through another call site.

        This keeps the analysis context-sensitive: when two workflows call the same reusable workflow, the
        attacker-controlled input one of them passes in only comes back out to that caller.
        """
        if self.trust is Trust.CALLER:
            return None  # stands for "whatever the caller passes"; the caller's real data is tracked separately
        if not self.entries:
            return self  # originated inside the callee
        if self.entries[-1] != origin:
            return None
        return replace(self, entries=self.entries[:-1])

    @property
    def flow(self) -> str:
        return " -> ".join((self.source, *self.via))


EMPTY: frozenset[Taint] = frozenset()


def union(sets: Iterable[frozenset[Taint]]) -> frozenset[Taint]:
    out: set[Taint] = set()
    for item in sets:
        out |= item
    return frozenset(out)


def through(taints: frozenset[Taint], hop: str, inferred: bool = False) -> frozenset[Taint]:
    return frozenset(t.through(hop, inferred) for t in taints)


# --- the catalogue of attacker-controlled contexts -----------------------------

PR_EVENTS = frozenset({"pull_request", "pull_request_target", "pull_request_review", "pull_request_review_comment"})
ISSUE_EVENTS = frozenset({"issues", "issue_comment"})
COMMENT_EVENTS = frozenset({"issue_comment", "pull_request_review_comment", "commit_comment", "discussion_comment"})
DISCUSSION_EVENTS = frozenset({"discussion", "discussion_comment"})
DIFF_EVENTS = frozenset({"pull_request", "pull_request_target", "push", "merge_group"})

# Events anyone can cause that still run with secrets and a token that can write.
ANYONE_PRIVILEGED = frozenset({
    "pull_request_target", "issues", "issue_comment", "discussion", "discussion_comment", "workflow_run", "gollum",
})
# Events whose runs from forks get a read-only token and no secrets.
FORK_RESTRICTED = frozenset({"pull_request", "pull_request_review", "pull_request_review_comment"})


@dataclass(frozen=True)
class SourceSpec:
    segments: tuple[str, ...]
    events: frozenset[str]
    description: str
    trust: Trust = Trust.EXTERNAL

    @property
    def path(self) -> str:
        return ".".join(self.segments)


def _spec(path: str, events: Iterable[str], description: str, trust: Trust = Trust.EXTERNAL) -> SourceSpec:
    return SourceSpec(tuple(path.split(".")), frozenset(events), description, trust)


def _commit_fields(prefix: str, events: Iterable[str], what: str) -> list[SourceSpec]:
    return [
        _spec(f"{prefix}.message", events, f"{what} message"),
        _spec(f"{prefix}.author.name", events, f"{what} author name"),
        _spec(f"{prefix}.author.email", events, f"{what} author email"),
        _spec(f"{prefix}.committer.name", events, f"{what} committer name"),
        _spec(f"{prefix}.committer.email", events, f"{what} committer email"),
    ]


SOURCES: tuple[SourceSpec, ...] = (
    _spec("github.event.issue.title", ISSUE_EVENTS, "issue title"),
    _spec("github.event.issue.body", ISSUE_EVENTS, "issue body"),
    _spec("github.event.pull_request.title", PR_EVENTS, "pull request title"),
    _spec("github.event.pull_request.body", PR_EVENTS, "pull request description"),
    _spec("github.event.pull_request.head.ref", PR_EVENTS, "pull request branch name"),
    _spec("github.event.pull_request.head.label", PR_EVENTS, "pull request head label (owner:branch)"),
    _spec("github.event.pull_request.head.repo.default_branch", PR_EVENTS, "fork's default branch name"),
    _spec("github.event.pull_request.head.repo.description", PR_EVENTS, "fork's repository description"),
    _spec("github.event.pull_request.head.repo.homepage", PR_EVENTS, "fork's homepage URL"),
    _spec("github.head_ref", PR_EVENTS, "pull request branch name"),
    _spec("github.event.comment.body", COMMENT_EVENTS, "comment body"),
    _spec("github.event.review.body", {"pull_request_review"}, "review body"),
    _spec("github.event.discussion.title", DISCUSSION_EVENTS, "discussion title"),
    _spec("github.event.discussion.body", DISCUSSION_EVENTS, "discussion body"),
    _spec("github.event.pages.*.page_name", {"gollum"}, "wiki page name"),
    _spec("github.event.pages.*.title", {"gollum"}, "wiki page title"),
    *_commit_fields("github.event.commits.*", {"push"}, "pushed commit"),
    *_commit_fields("github.event.head_commit", {"push"}, "head commit"),
    *_commit_fields("github.event.merge_group.head_commit", {"merge_group"}, "merge queue commit"),
    *_commit_fields("github.event.workflow_run.head_commit", {"workflow_run"}, "triggering run's commit"),
    _spec("github.event.workflow_run.head_branch", {"workflow_run"}, "branch name of the triggering run"),
    _spec("github.event.workflow_run.display_title", {"workflow_run"}, "title of the triggering run"),
    _spec("github.event.workflow_run.pull_requests.*.head.ref", {"workflow_run"}, "pull request branch name"),
    _spec("github.event.workflow_run.head_repository.description", {"workflow_run"}, "fork's description"),
    _spec("github.event.client_payload", {"repository_dispatch"}, "repository_dispatch payload", Trust.COLLABORATOR),
)


def _compatible(path: tuple[str, ...], segments: tuple[str, ...]) -> bool:
    """Prefix-compatible: `github.event.issue` (a parent object) and `github.event.issue.title` both match."""
    return all(a == "*" or b == "*" or a == b for a, b in zip(path, segments, strict=False))  # prefix match


def catalog_taints(path: tuple[str, ...]) -> frozenset[Taint]:
    if path[:3] == ("github", "event", "inputs"):
        return EMPTY  # resolved by the scope, which knows the declared input types
    return frozenset(
        Taint(spec.path, spec.description, spec.trust, spec.events)
        for spec in SOURCES
        if _compatible(path, spec.segments)
    )


# --- how bad is it? -------------------------------------------------------------


@dataclass(frozen=True)
class Exposure:
    severity: Severity
    reason: str
    taint: Taint


def _events(events: Iterable[str]) -> str:
    return ", ".join(f"`{e}`" for e in sorted(events))


def assess(taint: Taint, triggers: frozenset[str] | None) -> Exposure:
    """Severity of `taint` reaching a code sink in a workflow that runs on `triggers` (None = unknown)."""
    if taint.trust is Trust.COLLABORATOR:
        how = f" via {_events(taint.events)}" if taint.events else ""
        return Exposure(Severity.LOW, f"It is set by anyone allowed to trigger the workflow{how}", taint)
    if taint.trust is Trust.CALLER:
        return Exposure(
            Severity.LOW,
            "It is supplied by whichever workflow calls this one; that is only safe if every caller passes "
            "trusted data",
            taint,
        )

    events = taint.events
    if triggers is None and not taint.bound:
        return Exposure(
            Severity.HIGH,
            "It is attacker-controlled when the calling workflow runs on "
            f"{_events(events) if events else 'an untrusted event'}; this file can't tell which events call it",
            taint,
        )
    if events is None:
        reach = triggers or frozenset()
    elif triggers is None or taint.bound:
        reach = events
    else:
        reach = events & triggers

    if not reach:
        return Exposure(
            Severity.LOW,
            "It is attacker-controlled, but none of this workflow's triggers "
            f"({_events(triggers or ())}) populate it, so it is dormant until the triggers change",
            taint,
        )
    if hot := reach & ANYONE_PRIVILEGED:
        return Exposure(
            Severity.CRITICAL,
            f"Anyone with a GitHub account can set it via {_events(hot)}, which runs with repository secrets "
            "and, unless `permissions:` limits it, a GITHUB_TOKEN that can write",
            taint,
        )
    if privileged := reach - FORK_RESTRICTED:
        return Exposure(
            Severity.HIGH,
            f"An outside contributor can influence it via {_events(privileged)}, which runs with repository secrets",
            taint,
        )
    return Exposure(
        Severity.MEDIUM,
        f"A fork can set it via {_events(reach)}; fork runs get no secrets and a read-only token, but the attacker "
        "still runs code on your runner (cache poisoning, artifact tampering)",
        taint,
    )


def rank(taints: Iterable[Taint], triggers: frozenset[str] | None) -> list[Exposure]:
    """Exposures from most to least severe, one per distinct source/flow."""
    seen: dict[tuple[str, str], Exposure] = {}
    for taint in sorted(taints, key=_stable):  # sets of taints iterate in a different order on every run
        exposure = assess(taint, triggers)
        key = (taint.source, taint.flow)
        if key not in seen or exposure.severity > seen[key].severity:
            seen[key] = exposure
    return sorted(seen.values(), key=exposure_order)


def _stable(taint: Taint) -> tuple:
    return (taint.source, taint.flow, taint.description, taint.trust.value, sorted(taint.events or ()),
            taint.events is None, taint.via, taint.entries, taint.bound, taint.inferred)


def exposure_order(exposure: Exposure) -> tuple:
    """Most severe first; ties in a fixed order, so the same input always gives the same report."""
    return (-int(exposure.severity), exposure.taint.flow, exposure.reason, _stable(exposure.taint))


def flow_confidence(exposure: Exposure, triggers: frozenset[str] | None) -> tuple[Confidence, str]:
    """How certain the flow behind `exposure` is, with the reason."""
    taint = exposure.taint
    if taint.inferred:
        return Confidence.MEDIUM, "part of the path was inferred from shell script text"
    if taint.trust is Trust.CALLER:
        return Confidence.MEDIUM, "it depends on what the workflows calling this file pass in"
    if triggers is None and not taint.bound:
        return Confidence.MEDIUM, "it depends on which workflows call this file"
    return Confidence.HIGH, "every step of the path follows from the workflow's structure"


def flow_path(taint: Taint) -> list[str]:
    """The attack path as a list: the source (with what it is), then every hop."""
    return [f"{taint.source} ({taint.description})", *taint.via]


def describe(exposures: list[Exposure], limit: int = 3) -> list[str]:
    """Detail lines for a finding: other sources that reach the same sink (the main path is `Finding.flow`)."""
    lines: list[str] = []
    others = []
    for exposure in exposures[1:]:
        label = f"{exposure.taint.flow} [{exposure.severity.label}]"
        if label not in others:
            others.append(label)
    if others:
        extra = f" (+{len(others) - limit} more)" if len(others) > limit else ""
        lines.append("also: " + "; ".join(others[:limit]) + extra)
    return lines
