"""What keeps outsiders out of a job: its `if:`, guard steps before a step, the jobs it needs, and its callers.

Conditions are evaluated, not pattern-matched: `github.event_name != 'workflow_run' || head.repo.full_name ==
github.repository` keeps forks out of a `workflow_run` run, and `needs.authorize.outputs.ok == 'true'` keeps out
anyone the `authorize` job turned away. Everything is evaluated in two situations:

* an outsider acts alone: someone without write access opens a pull request from a fork, comments, reviews.
  What blocks this needs a maintainer to act first (add a label, comment, approve), a MAINTAINER gate.
* a maintainer triggers the run (comments, labels, approves) on an outsider's pull request. What blocks even
  this only ever runs for the repository's own branches, whose authors have write access: a SAME_REPO gate.

Values are three-valued: a known value or UNKNOWN. A gate only counts when it is *known* to block.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from .expressions import Binary, Call, Ident, Index, Literal, Node, Not, Prop, context_path, try_parse
from .workflow import Job, Step, as_map, as_text

if TYPE_CHECKING:
    from .analysis import Analysis


class _Unknown:
    def __repr__(self) -> str:
        return "UNKNOWN"


UNKNOWN: Any = _Unknown()


@dataclass(frozen=True)
class Opaque:
    """A string whose exact value isn't known. `literal` says how it compares with a string literal: False when
    it never equals one (an outsider's login is not a name written in the workflow), None when unknown."""
    name: str
    literal: bool | None = None


ATTACKER = Opaque("outsider", literal=False)  # the outsider's login, or their fork's `owner/name`
# The user who triggered the run: the outsider, unless they get a bot to act for them (e.g. `@dependabot rebase`
# on their own pull request makes `dependabot[bot]` the actor), so it may equal any `...[bot]` name.
TRIGGERER = Opaque("triggering user", literal=False)
FORK_OR_NULL = Opaque("fork-or-null", literal=False)  # a head repository name when the event is unknown
THIS_REPO = Opaque("repository")  # github.repository
THIS_OWNER = Opaque("owner")  # github.repository_owner


@dataclass(frozen=True)
class OneOf:
    """One of several strings (GitHub compares strings case-insensitively)."""
    values: frozenset[str]


@dataclass(frozen=True)
class NotIn:
    """Some string that is none of `values`."""
    values: frozenset[str]


@dataclass(frozen=True)
class Denied:
    """A permission check's verdict for an outsider; its exact spelling ('false', 'no', '') isn't known."""


DENIED = Denied()
_YES = frozenset({"true", "yes", "y", "1", "ok", "allowed", "authorized", "approved", "trusted"})

OUTSIDER_ASSOCIATIONS = OneOf(frozenset({"none", "contributor", "first_time_contributor", "first_timer", "mannequin"}))
# Pull request / issue actions only someone with triage or write access can cause.
MAINTAINER_ACTIONS = frozenset({
    "labeled", "unlabeled", "assigned", "unassigned", "review_requested", "review_request_removed", "milestoned",
    "demilestoned", "locked", "unlocked", "pinned", "unpinned", "transferred", "enqueued", "dequeued",
})
# Events an outsider can cause (directly, or by opening a pull request whose run triggers another).
OUTSIDER_EVENTS = frozenset({
    "pull_request", "pull_request_target", "pull_request_review", "pull_request_review_comment", "issues",
    "issue_comment", "discussion", "discussion_comment", "workflow_run", "gollum", "fork", "watch",
})
# Events whose payload has `pull_request`, and so `pull_request.head.repo`.
PR_PAYLOAD = frozenset({"pull_request", "pull_request_target", "pull_request_review", "pull_request_review_comment"})

_PR_HEAD_NAMES = frozenset({("github", "event", "pull_request", "head", "repo", "full_name")})
_RUN_HEAD_NAMES = frozenset({("github", "event", "workflow_run", "head_repository", "full_name")})
_PR_FORK = ("github", "event", "pull_request", "head", "repo", "fork")
_RUN_FORK = ("github", "event", "workflow_run", "head_repository", "fork")
_REPOSITORY = frozenset({("github", "repository"), ("github", "event", "repository", "full_name")})
_OWNER = frozenset({("github", "repository_owner"), ("github", "event", "repository", "owner", "login")})
_PR_AUTHOR = frozenset({
    ("github", "event", "pull_request", "user", "login"),
    ("github", "event", "pull_request", "head", "user", "login"),
    ("github", "event", "pull_request", "head", "repo", "owner", "login"),
})
_ISSUE_AUTHOR = frozenset({("github", "event", "issue", "user", "login")})
_RUN_AUTHOR = frozenset({
    ("github", "event", "workflow_run", "head_repository", "owner", "login"),
    ("github", "event", "workflow_run", "actor", "login"),
    ("github", "event", "workflow_run", "triggering_actor", "login"),
})
_TRIGGERING_USER = frozenset({
    ("github", "actor"), ("github", "triggering_actor"), ("github", "event", "sender", "login"),
    ("github", "event", "comment", "user", "login"), ("github", "event", "review", "user", "login"),
})
_TRIGGERING_ASSOCIATION = frozenset({
    ("github", "event", "comment", "author_association"), ("github", "event", "review", "author_association"),
})
_AUTHOR_ASSOCIATION = frozenset({
    ("github", "event", "pull_request", "author_association"), ("github", "event", "issue", "author_association"),
})
_STATUS_FUNCTIONS = frozenset({"always", "success", "failure", "cancelled"})


@dataclass(frozen=True)
class World:
    maintainer: bool  # False: an outsider acts alone; True: a maintainer triggers it on an outsider's PR
    event: str | None  # the triggering event; None when it depends on unknown callers
    results: tuple[tuple[str, Any], ...] = ()  # known `needs.<job>.result` values
    denied: frozenset[tuple[str, str]] = frozenset()  # (job, output) holding a permission check's refusal
    merged: bool | None = None  # `pull_request.merged`, when fixed

    def result(self, job: str) -> Any:
        return dict(self.results).get(job, UNKNOWN)


def _lookup(path: tuple[str, ...], world: World) -> Any:
    event = world.event
    if path == ("github", "event_name"):
        return UNKNOWN if event is None else event
    if path in _REPOSITORY:
        return THIS_REPO
    if path in _OWNER:
        return THIS_OWNER
    if path in _PR_HEAD_NAMES:
        return FORK_OR_NULL if event is None else ATTACKER if event in PR_PAYLOAD else None
    if path in _RUN_HEAD_NAMES:
        return FORK_OR_NULL if event is None else ATTACKER if event == "workflow_run" else None
    if path in (_PR_FORK, _RUN_FORK):
        if event is None:
            return UNKNOWN
        return True if event in (PR_PAYLOAD if path == _PR_FORK else {"workflow_run"}) else None
    if path in _PR_AUTHOR:
        return UNKNOWN if event is None else ATTACKER if event in PR_PAYLOAD else None
    if path in _ISSUE_AUTHOR:
        return UNKNOWN if event is None else ATTACKER if event in ("issues", "issue_comment") else None
    if path in _RUN_AUTHOR:
        return UNKNOWN if event is None else ATTACKER if event == "workflow_run" else None
    if path in _TRIGGERING_USER:
        return UNKNOWN if world.maintainer else TRIGGERER
    if path in _TRIGGERING_ASSOCIATION:
        return UNKNOWN if world.maintainer else OUTSIDER_ASSOCIATIONS
    if path in _AUTHOR_ASSOCIATION:
        return OUTSIDER_ASSOCIATIONS
    if path == ("github", "event", "action"):
        return UNKNOWN if world.maintainer else NotIn(MAINTAINER_ACTIONS)
    if path[:3] == ("github", "event", "label"):
        return UNKNOWN if world.maintainer else None  # only someone with triage access adds labels
    if path == ("github", "event", "pull_request", "merged"):
        if world.merged is not None:
            return world.merged
        return UNKNOWN if world.maintainer else False
    if len(path) == 3 and path[0] == "needs" and path[2] == "result":
        return world.result(path[1])
    if len(path) == 4 and path[0] == "needs" and path[2] == "outputs":
        if (path[1], path[3]) in world.denied:
            return DENIED
        return "" if world.result(path[1]) == "skipped" else UNKNOWN
    return UNKNOWN


# --- evaluation ----------------------------------------------------------------


def _truthy(value: Any) -> Any:
    if value is UNKNOWN or value is FORK_OR_NULL or isinstance(value, Denied):
        return UNKNOWN  # null or a name; 'false' and 'no' are truthy strings
    if value is None:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0 and not math.isnan(value)
    if isinstance(value, str):
        return value != ""
    return True  # Opaque names, OneOf, NotIn, arrays and objects


def _number(value: Any) -> float:
    if value is None or value is False:
        return 0.0
    if value is True:
        return 1.0
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return 0.0
        try:
            return float(text)
        except ValueError:
            return math.nan
    return math.nan


def _equal(a: Any, b: Any) -> Any:
    if a is UNKNOWN or b is UNKNOWN:
        return UNKNOWN
    for x, y in ((a, b), (b, a)):
        if x is FORK_OR_NULL:
            return UNKNOWN if y is None or isinstance(y, (bool, int, float)) or y is FORK_OR_NULL else False
        if isinstance(x, Opaque):
            if isinstance(y, Opaque):
                return x == y
            if isinstance(y, str):
                if x is TRIGGERER and y.strip().lower().endswith("[bot]"):
                    return UNKNOWN
                return UNKNOWN if x.literal is None else x.literal
            return False
        if isinstance(x, Denied):
            return False if y is True or (isinstance(y, str) and y.strip().lower() in _YES) else UNKNOWN
        if isinstance(x, OneOf):
            if not isinstance(y, str):
                return UNKNOWN
            if y.lower() not in x.values:
                return False
            return True if len(x.values) == 1 else UNKNOWN
        if isinstance(x, NotIn):
            return False if isinstance(y, str) and y.lower() in x.values else UNKNOWN
    if isinstance(a, (list, dict)) or isinstance(b, (list, dict)):
        return a is b
    if isinstance(a, str) and isinstance(b, str):
        return a.lower() == b.lower()
    x, y = _number(a), _number(b)
    return not (math.isnan(x) or math.isnan(y)) and x == y


def _contains(haystack: Any, needle: Any) -> Any:
    if isinstance(haystack, list):
        found: Any = False
        for item in haystack:
            same = _equal(item, needle)
            if same is True:
                return True
            if same is UNKNOWN:
                found = UNKNOWN
        return found
    if isinstance(haystack, OneOf):
        return _equal(haystack, needle)
    if isinstance(haystack, str) and isinstance(needle, str):
        return needle.lower() in haystack.lower()
    return UNKNOWN


def evaluate(node: Node, world: World, success: Any = UNKNOWN) -> Any:
    """The value of `node` in `world`; `success` is what `success()` returns."""
    if isinstance(node, Literal):
        return node.value
    if isinstance(node, Not):
        value = _truthy(evaluate(node.operand, world, success))
        return UNKNOWN if value is UNKNOWN else not value
    if isinstance(node, Binary):
        if node.op in ("&&", "||"):  # these return one of their operands
            left = evaluate(node.left, world, success)
            truth = _truthy(left)
            if (truth is False and node.op == "&&") or (truth is True and node.op == "||"):
                return left
            right = evaluate(node.right, world, success)
            if truth is not UNKNOWN:
                return right
            if node.op == "&&":
                return False if _truthy(right) is False else UNKNOWN
            return True if _truthy(right) is True else UNKNOWN
        left, right = evaluate(node.left, world, success), evaluate(node.right, world, success)
        if node.op in ("==", "!="):
            same = _equal(left, right)
            return same if node.op == "==" or same is UNKNOWN else not same
        return UNKNOWN  # <, <=, >, >=
    if isinstance(node, Call):
        name = node.name
        if name == "always":
            return True
        if name == "cancelled":
            return False
        if name == "success":
            return success
        if name == "failure":
            return False if success is True else UNKNOWN
        args = [evaluate(a, world, success) for a in node.args]
        if name == "contains" and len(args) == 2:
            return _contains(args[0], args[1])
        if name == "fromjson" and len(args) == 1 and isinstance(args[0], str):
            try:
                return json.loads(args[0])
            except ValueError:
                return UNKNOWN
        if name in ("startswith", "endswith") and len(args) == 2 and all(isinstance(a, str) for a in args):
            text, part = args[0].lower(), args[1].lower()
            return text.startswith(part) if name == "startswith" else text.endswith(part)
        return UNKNOWN
    if isinstance(node, (Ident, Prop, Index)):
        path = context_path(node)
        return UNKNOWN if path is None else _lookup(path, world)
    return UNKNOWN


def _parse(condition: str | None) -> Node | None:
    """The condition as an expression; None when missing, or text around `${{ }}` (always a non-empty string)."""
    if condition is None or not condition.strip():
        return None
    text = condition.strip()
    if "${{" in text:
        if not (text.startswith("${{") and text.endswith("}}") and text.count("${{") == 1):
            return None
        text = text[3:-2]
    return try_parse(text)


def _has_status(node: Node) -> bool:
    if isinstance(node, Call):
        return node.name in _STATUS_FUNCTIONS or any(_has_status(a) for a in node.args)
    if isinstance(node, Not):
        return _has_status(node.operand)
    if isinstance(node, Binary):
        return _has_status(node.left) or _has_status(node.right)
    if isinstance(node, (Prop, Index)):
        return _has_status(node.obj)
    return False


def condition_blocks(condition: str | None, world: World, success: Any = UNKNOWN) -> bool:
    """Whether a job's or step's `if:` is known to be false in `world`. Without a status function GitHub adds
    `success() &&`, so a missing or unreadable condition blocks only when something it needs failed."""
    node = _parse(condition)
    if node is None:
        return success is False
    if not _has_status(node):
        node = Binary("&&", Call("success", ()), node)
    return _truthy(evaluate(node, world, success)) is False


def _events(triggers: frozenset[str] | None) -> list[str | None]:
    """The events to try: those an outsider can cause, or one unknown event when the callers aren't known."""
    return [None] if triggers is None else sorted(triggers & OUTSIDER_EVENTS)


def same_repo_guard(*conditions: str | None, triggers: frozenset[str] | None = None) -> bool:
    """Whether these `if:` conditions (all of which must hold, e.g. a job's and a step's) keep out every pull
    request from a fork, even one a maintainer triggers the run for: only the repository's own branches, whose
    authors have write access, get through."""
    events = _events(triggers)
    if not events or not any(conditions):
        return False
    return all(any(condition_blocks(c, World(True, event)) for c in conditions if c) for event in events)


# --- gates ---------------------------------------------------------------------


@dataclass(frozen=True)
class Gate:
    kind: str  # SAME_REPO or MAINTAINER
    reason: str  # what keeps outsiders out, in words


SAME_REPO, MAINTAINER = "same-repo", "maintainer"

_EXIT = re.compile(r"(?:^|[;&|{]|\bthen|\belse)\s*exit\s+(?:[1-9]\d*|\$\?)\b|^\s*false\s*$", re.MULTILINE)
_FAIL_JS = re.compile(r"core\s*\.\s*setFailed\s*\(|process\s*\.\s*exit\s*\(\s*[1-9]|\bthrow\b")
PERMISSION_ACTIONS = frozenset({
    "themoddinginquisition/actions-team-membership", "prince-chrismc/check-actor-permissions-action",
    "sushichop/action-repository-permission", "lannonbr/repo-permission-check-action",
    "skjnldsv/check-actor-permission", "actions-cool/check-user-permission", "xt0rted/slash-command-action",
    "tspascoal/get-user-teams-membership",
})
PERMISSION_SCRIPT = re.compile(
    r"getCollaboratorPermissionLevel|collaborators/[^\s/]+/permission|checkMembershipForUserInOrg|"
    r"getMembershipForUserInOrg|/teams/[^\s/]+/memberships/|\bcheckCollaborator\b",
    re.IGNORECASE,
)
_EXPR = re.compile(r"\$\{\{\s*(.*?)\s*\}\}")
_SAME_REPO_CHECK = re.compile(
    r"\$__HEAD_REPO\b[\"']?\s*!=\s*[\"']?\$\{?GITHUB_REPOSITORY\b|"
    r"\$\{?GITHUB_REPOSITORY\}?[\"']?\s*!=\s*[\"']?\$__HEAD_REPO\b|"
    r"\$__HEAD_FORK\b[\"']?\s*==?\s*[\"']?true\b"
)
_ACTOR_CHECK = re.compile(r"\$\{?GITHUB_ACTOR\}?[\"']?\s*!=|!=\s*[\"']?\$\{?GITHUB_ACTOR\b")


def _marker(inner: str) -> str | None:
    node = try_parse(inner)
    path = context_path(node) if node is not None else None
    if path is None:
        return None
    if path in _PR_HEAD_NAMES or path in _RUN_HEAD_NAMES:
        return "$__HEAD_REPO"
    if path in (_PR_FORK, _RUN_FORK):
        return "$__HEAD_FORK"
    if path in _REPOSITORY:
        return "$GITHUB_REPOSITORY"
    if path in (("github", "actor"), ("github", "triggering_actor"), ("github", "event", "sender", "login")):
        return "$GITHUB_ACTOR"
    return None


def _normalized(script: str, env: dict[str, str]) -> str:
    """`script` with expressions and `$VAR`s standing for the head repository, the fork flag, the repository or the
    actor written as `$__HEAD_REPO`, `$__HEAD_FORK`, `$GITHUB_REPOSITORY` and `$GITHUB_ACTOR`."""
    text = _EXPR.sub(lambda m: _marker(m.group(1)) or m.group(0), script)
    for name, raw in env.items():
        match = _EXPR.fullmatch(raw.strip())
        mark = _marker(match.group(1)) if match else None
        if mark:
            text = re.sub(r"\$\{?" + re.escape(name) + r"\b\}?", lambda _m, m=mark: m, text)  # case matters
    return text


_BLOCK_END = re.compile(r"\b(?:fi|else|elif)\b")


def _exits_when(check: re.Pattern[str], text: str) -> bool:
    """Whether the script fails right after a `check` comparison holds: `if [ "$A" != "$B" ]; then ... exit 1`
    (before the `fi`/`else`), or `[ "$A" != "$B" ] && exit 1`."""
    for match in check.finditer(text):
        rest = text[match.end():]
        end = _BLOCK_END.search(rest)
        block = rest[:end.start()] if end else rest
        line = rest.split("\n", 1)[0]
        if ("then" in block and _EXIT.search(block)) or re.search(r"&&\s*(?:\{\s*)?(?:echo[^;&|\n]*;\s*)?exit\s+[1-9]",
                                                                  line):
            return True
    return False


def _step_env(step: Step) -> dict[str, str]:
    """The env vars the step sees, with their names' original case (shell variables are case-sensitive)."""
    env: dict[str, str] = {}
    data = step.doc.data
    shared = data.get("env") if isinstance(data, dict) else None
    nodes = [] if step.job.composite else [shared, step.job.node.get("env")]
    for node in [*nodes, step.node.get("env")]:
        for key, value in as_map(node).items():
            text = as_text(value)
            if text is not None:
                env[str(key)] = text
    return env


def _only_fails(script: str) -> bool:
    """A script that does nothing but print and fail (`echo "not allowed"; exit 1`)."""
    lines = [line.strip() for line in script.splitlines() if line.strip() and not line.strip().startswith("#")]
    rest = [line for line in lines if not re.match(r"(?:echo|printf)\b", line)]
    return bool(rest) and all(_EXIT.search(line) for line in rest)


def _disabled_by_flag(value: object) -> bool:
    """Whether `continue-on-error:` may be true (an expression might be)."""
    if value is None or value is False:
        return False
    return str(value).strip().lower() not in ("false", "")


@dataclass
class Gates:
    """Gate facts for one analyzed document, computed on demand and cached."""
    analysis: Analysis
    entry: dict[bool, str] = field(default_factory=dict)  # world.maintainer -> why every caller is gated
    _jobs: dict[tuple, tuple[str | None, str | None]] = field(default_factory=dict)
    _steps: dict[tuple, str | None] = field(default_factory=dict)
    _by_id: dict[str, Job] | None = None

    def job_by_id(self, name: str) -> Job | None:
        if self._by_id is None:
            self._by_id = {job.id.lower(): job for job in self.analysis.jobs}
        return self._by_id.get(name.lower())

    # -- guard steps --

    def step_guard(self, step: Step, world: World) -> str | None:
        """Why `step` fails its job in `world`, stopping every later step; None if it doesn't."""
        key = (step.job.id, step.index, world)
        if key not in self._steps:
            self._steps[key] = self._step_guard(step, world)
        return self._steps[key]

    def _step_guard(self, step: Step, world: World) -> str | None:
        if _disabled_by_flag(step.node.get("continue-on-error")):
            return None
        condition = as_text(step.node.get("if"))
        if condition_blocks(condition, world):
            return None  # skipped
        where = f"{step.describe()} (line {step.position()[0]})"
        ref = step.uses_ref
        if step.run:
            node = _parse(condition)
            if node is not None and _only_fails(step.run) and _truthy(evaluate(node, world)) is True:
                return f"{where} fails the job"
            text = _normalized(step.run, _step_env(step))
            if _EXIT.search(text):
                if _exits_when(_SAME_REPO_CHECK, text):
                    return f"{where} stops the job for pull requests from forks"
                if not world.maintainer and _exits_when(_ACTOR_CHECK, text):
                    return f"{where} stops the job unless one of the allowed users started it"
                if not world.maintainer and PERMISSION_SCRIPT.search(step.run):
                    return f"{where} stops the job unless the user has write access"
            return None
        if world.maintainer or ref is None or ref.kind != "remote":
            return None
        if ref.slug in PERMISSION_ACTIONS:
            return f"`{ref.slug}` ({where}) stops the job unless the user is a maintainer"
        if ref.slug == "actions/github-script":
            script = as_text(step.with_.get("script")) or ""
            if PERMISSION_SCRIPT.search(script) and _FAIL_JS.search(script):
                return f"{where} stops the job unless the user has write access"
        return None

    def verdict_outputs(self, job: Job) -> frozenset[str]:
        """The job's outputs that carry a permission check's verdict (e.g. `is_authorized`)."""
        checks = set()
        for step in job.steps:
            ref = step.uses_ref
            remote = ref is not None and ref.kind == "remote"
            script = step.run or (as_text(step.with_.get("script")) if remote and ref.slug == "actions/github-script"
                                  else None) or ""
            if step.id and (PERMISSION_SCRIPT.search(script) or (remote and ref.slug in PERMISSION_ACTIONS)):
                checks.add(step.id.lower())
        return frozenset(
            str(name).lower() for name, value in as_map(job.node.get("outputs")).items()
            if any(f"steps.{c}.outputs." in (as_text(value) or "").lower() for c in checks)
        )

    # -- jobs --

    def _with_needs(self, job: Job, world: World) -> tuple[World, Any, list[tuple[str, str]]]:
        """`world` plus what the jobs `job` needs do in it; the value of `success()`; which needed jobs fail, why."""
        results = dict(world.results)
        denied = set(world.denied)
        blocked: list[tuple[str, str]] = []
        for name in job.needs:
            needed = self.job_by_id(name)
            if needed is None:
                continue
            reason, how = self.job_blocked(needed, world)
            if reason is not None:
                results[name.lower()] = "skipped" if how == "condition" else OneOf(frozenset({"failure", "skipped"}))
                blocked.append((needed.id, reason))
            if not world.maintainer:
                denied |= {(name.lower(), output) for output in self.verdict_outputs(needed)}
        success: Any = False if blocked else (True if not job.needs else UNKNOWN)
        full = World(world.maintainer, world.event, tuple(sorted(results.items())), frozenset(denied), world.merged)
        return full, success, blocked

    def job_blocked(self, job: Job, world: World) -> tuple[str | None, str | None]:
        """(why `job` never finishes successfully in `world`, "condition" or "step"), or (None, None)."""
        key = (job.id, world)
        if key not in self._jobs:
            self._jobs[key] = (None, None)  # a `needs:` cycle: assume nothing while visiting
            reason = self.condition_reason(job, world)
            if reason is not None:
                self._jobs[key] = (reason, "condition")
            else:
                guard = next((g for s in job.steps if (g := self.step_guard(s, world)) is not None), None)
                self._jobs[key] = (guard, "step" if guard else None)
        return self._jobs[key]

    def condition_reason(self, job: Job, world: World) -> str | None:
        """Why the job's `if:` (given what the jobs it needs do) keeps it from running in `world`."""
        full, success, blocked = self._with_needs(job, world)
        if not condition_blocks(job.condition, full, success):
            return None
        alone = World(world.maintainer, world.event, merged=world.merged)
        if condition_blocks(job.condition, alone, True if not job.needs else UNKNOWN):
            if world.maintainer:
                return f"the `if:` of job `{job.id}` keeps out outsiders' pull requests"
            return f"the `if:` of job `{job.id}` needs a maintainer to act first (a label, comment or review)"
        if blocked:
            name, why = blocked[0]
            return f"job `{job.id}` needs `{name}`, where {why}"
        checker = sorted({j for j, _ in full.denied})
        return f"job `{job.id}` only runs when `{checker[0]}` finds that the user has write access" if checker \
            else f"the `if:` of job `{job.id}` keeps it out"

    def blocked_at(self, job: Job, step: Step | None, world: World) -> str | None:
        """Why outsiders can't reach `step` (or, for None, any part of the job) in `world`."""
        if world.maintainer in self.entry:
            return self.entry[world.maintainer]
        if step is None:
            return self.job_blocked(job, world)[0]
        reason = self.condition_reason(job, world)
        if reason is not None:
            return reason
        for earlier in job.steps[:step.index]:
            guard = self.step_guard(earlier, world)
            if guard is not None:
                return guard
        full, _, _ = self._with_needs(job, world)
        if condition_blocks(as_text(step.node.get("if")), full):
            return f"the `if:` of {step.describe()} keeps it out"
        return None

    def gate(self, job: Job | None, step: Step | None = None, merged: bool | None = None) -> Gate | None:
        """The strongest gate in front of `step` (or the whole job) for every event an outsider can use."""
        events = _events(self.analysis.triggers)
        if not events:
            return None
        for maintainer, kind in ((True, SAME_REPO), (False, MAINTAINER)):
            if job is None:
                if maintainer in self.entry:
                    return Gate(kind, self.entry[maintainer])
                continue
            reasons = [self.blocked_at(job, step, World(maintainer, event, merged=merged)) for event in events]
            if all(reasons):
                return Gate(kind, str(reasons[0]))
        return None


def gates_of(analysis: Analysis) -> Gates:
    if analysis.gates is None:
        analysis.gates = Gates(analysis)
    return analysis.gates


def gate(analysis: Analysis, job: Job | None, step: Step | None = None) -> Gate | None:
    return gates_of(analysis).gate(job, step)


def link_entry_gates(analyses: dict) -> None:
    """A reusable workflow or composite action is gated when it has no outsider trigger of its own and every call
    that can bring in an outsider's event comes from a gated job or step."""
    callers: dict[Any, list[tuple[Analysis, Any]]] = {}
    for analysis in analyses.values():
        for call in analysis.calls:
            if call.target in analyses and (call.triggers is None or call.triggers & OUTSIDER_EVENTS):
                callers.setdefault(call.target, []).append((analysis, call))
    for _ in range(8):  # call depth is bounded
        changed = False
        for target, calls in callers.items():
            callee = gates_of(analyses[target])
            if analyses[target].own_triggers & OUTSIDER_EVENTS:
                continue
            for maintainer in (True, False):
                if maintainer in callee.entry:
                    continue
                reasons = [_caller_reason(caller, call, maintainer) for caller, call in calls]
                if reasons and all(reasons):
                    where = calls[0][0].doc.display
                    callee.entry[maintainer] = f"every call to it is gated ({where}: {reasons[0]})"
                    changed = True
        if not changed:
            break


def _caller_reason(caller: Analysis, call: Any, maintainer: bool) -> str | None:
    job = next((j for j in caller.jobs if j.id == call.job), None)
    if job is None:
        return None
    step = job.steps[call.step] if call.step is not None and call.step < len(job.steps) else None
    gates = gates_of(caller)
    events = _events(caller.triggers)
    reasons = [gates.blocked_at(job, step, World(maintainer, event)) for event in events]
    return reasons[0] if events and all(reasons) else None
