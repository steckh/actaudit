"""`if:` conditions that keep outsiders out of a job: only pull requests from the repository's own branches."""

from __future__ import annotations

import re
from collections.abc import Iterator

from .expressions import Binary, Literal, Node, Not, context_path, try_parse

# Where the pull request's code lives, per event.
_HEAD_REPO_NAMES = {
    ("github", "event", "pull_request", "head", "repo", "full_name"),
    ("github", "event", "workflow_run", "head_repository", "full_name"),
}
_HEAD_FORK_FLAGS = {
    ("github", "event", "pull_request", "head", "repo", "fork"),
    ("github", "event", "workflow_run", "head_repository", "fork"),
}
_REPOSITORY = ("github", "repository")
_OWNER_REPO = re.compile(r"^[\w.-]+/[\w.-]+$")
# Events whose payload has `pull_request.head.repo` / `workflow_run.head_repository`: for any other event the
# fork flag is null, and `null == false` is true in GitHub expressions, so a fork-flag test lets it through.
PR_EVENTS = frozenset({"pull_request", "pull_request_target", "workflow_run"})


def _strip(condition: str) -> str:
    text = condition.strip()
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2]
    return text


def _conjuncts(node: Node) -> Iterator[Node]:
    """The parts of a condition joined by top-level `&&`: each one must hold for the condition to hold."""
    if isinstance(node, Binary) and node.op == "&&":
        yield from _conjuncts(node.left)
        yield from _conjuncts(node.right)
    else:
        yield node


def _same_repo_test(node: Node) -> str | None:
    """"name" for a head-repository name check, "fork" for a fork-flag check, None otherwise."""
    if isinstance(node, Not):
        return "fork" if context_path(node.operand) in _HEAD_FORK_FLAGS else None
    if not (isinstance(node, Binary) and node.op == "=="):
        return None
    for side, other in ((node.left, node.right), (node.right, node.left)):
        path = context_path(side)
        if path in _HEAD_REPO_NAMES:
            if context_path(other) == _REPOSITORY:
                return "name"
            if isinstance(other, Literal) and isinstance(other.value, str) and _OWNER_REPO.match(other.value):
                return "name"  # a fixed `owner/repo`: only branches pushed to that repository
        if path in _HEAD_FORK_FLAGS and isinstance(other, Literal) and other.value is False:
            return "fork"
    return None


def same_repo_guard(*conditions: str | None, triggers: frozenset[str] | None = None) -> bool:
    """Whether the conditions (all of which must hold, e.g. a job's and a step's `if:`) only let pull requests
    from branches of this repository through. Their authors already have write access.

    A fork-flag test (`head.repo.fork == false`) also passes events without a pull request, so it only counts
    when every trigger is a pull request event.
    """
    for condition in conditions:
        if not condition:
            continue
        node = try_parse(_strip(condition))
        if node is None:
            continue
        for part in _conjuncts(node):
            kind = _same_repo_test(part)
            if kind == "name" or (kind == "fork" and triggers is not None and triggers <= PR_EVENTS):
                return True
    return False
