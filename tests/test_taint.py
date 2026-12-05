from __future__ import annotations

import pytest

from actaudit.models import Severity
from actaudit.taint import Taint, Trust, assess, catalog_taints


def sources(path: str) -> set[str]:
    return {t.source for t in catalog_taints(tuple(path.split(".")))}


@pytest.mark.parametrize(
    "path",
    [
        "github.event.issue.title",
        "github.event.pull_request.head.ref",
        "github.head_ref",
        "github.event.commits.*.message",
        "github.event.workflow_run.head_branch",
        "github.event.pages.*.page_name",
    ],
)
def test_untrusted_fields(path):
    assert path in sources(path)


@pytest.mark.parametrize(
    "path",
    [
        "github.event.pull_request.head.sha",
        "github.event.pull_request.number",
        "github.event.issue.number",
        "github.sha",
        "github.event_name",
        "github.repository",
        "github.event.pull_request.user.login",
    ],
)
def test_trusted_fields(path):
    assert sources(path) == set()


def test_parent_objects_are_tainted():
    assert "github.event.issue.title" in sources("github.event.issue")
    assert "github.event.issue.body" in sources("github")


def _issue_title() -> Taint:
    return next(iter(t for t in catalog_taints(("github", "event", "issue", "title"))))


def test_severity_follows_triggers():
    title = _issue_title()
    assert assess(title, frozenset({"issues"})).severity is Severity.CRITICAL
    assert assess(title, frozenset({"push"})).severity is Severity.LOW  # dormant
    assert assess(title, None).severity is Severity.HIGH  # unknown caller


def test_fork_only_events_are_medium():
    branch = next(iter(catalog_taints(("github", "head_ref"))))
    assert assess(branch, frozenset({"pull_request"})).severity is Severity.MEDIUM
    assert assess(branch, frozenset({"pull_request", "pull_request_target"})).severity is Severity.CRITICAL


def test_push_sources_are_high():
    message = next(iter(catalog_taints(("github", "event", "head_commit", "message"))))
    assert assess(message, frozenset({"push"})).severity is Severity.HIGH


def test_collaborator_and_caller_are_low():
    dispatch = Taint("inputs.x", "input", Trust.COLLABORATOR, frozenset({"workflow_dispatch"}))
    caller = Taint("inputs.x", "input", Trust.CALLER)
    assert assess(dispatch, frozenset({"workflow_dispatch"})).severity is Severity.LOW
    assert assess(caller, None).severity is Severity.LOW


def test_flow_and_hops():
    taint = _issue_title().through("env.TITLE").through("env.TITLE").through("steps.a.outputs.b")
    assert taint.flow == "github.event.issue.title -> env.TITLE -> steps.a.outputs.b"
