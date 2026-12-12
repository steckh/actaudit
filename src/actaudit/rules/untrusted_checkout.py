from __future__ import annotations

import re
from collections.abc import Iterator

from ..analysis import Analysis, Scope, shell_variables
from ..expressions import (
    Binary,
    Call,
    Literal,
    Node,
    context_path,
    expression_paths,
    find_expressions,
    referenced_paths,
    try_parse,
)
from ..guards import SAME_REPO, gate, gates_of
from ..impact import cache_writable, job_impact, low_value_job
from ..models import Confidence, Finding, Severity
from ..workflow import Job, Step, as_text
from ..yamlio import locate, locate_in
from .base import _COMMENT_LINE, WORKSPACE_EXEC, Options, Rule, RuleInfo, runs_workspace_code

# Said of a pwn request in a job with nothing to steal: it can still write the default branch's caches.
LOW_VALUE_NOTE = ("the job has a read-only GITHUB_TOKEN and no secrets, but the code still runs on a runner that can "
                  "poison the base branch's caches and the job's outputs")
_LOW_VALUE_NO_CACHE = ("the job has a read-only GITHUB_TOKEN, no secrets and a read-only cache, but the code still "
                       "runs on your runner and controls the job's outputs and artifacts")

PRIVILEGED_TRIGGERS = frozenset({"pull_request_target", "workflow_run", "issue_comment"})

# Context paths that name the pull request's own code.
_HEAD = tuple(tuple(p.split(".")) for p in (
    "github.event.pull_request.head.sha",
    "github.event.pull_request.head.ref",
    "github.event.pull_request.head.repo.full_name",
    "github.event.pull_request.head.repo.clone_url",
    "github.event.pull_request.head.repo.ssh_url",
    "github.event.pull_request.head.repo.git_url",
    "github.event.pull_request.merge_commit_sha",
    "github.head_ref",
    "github.event.workflow_run.head_sha",
    "github.event.workflow_run.head_branch",
    "github.event.workflow_run.head_commit.id",
    "github.event.workflow_run.head_repository.full_name",
    "github.event.workflow_run.pull_requests.*.head.sha",
    "github.event.workflow_run.pull_requests.*.head.ref",
))
# Branch names: resolved in the repository being checked out (this one unless `repository:` says otherwise), which
# has no branch of a fork. Only a pull request from this repository's own branches gets its code checked out.
_BRANCHES = tuple(tuple(p.split(".")) for p in (
    "github.event.pull_request.head.ref",
    "github.head_ref",
    "github.event.workflow_run.head_branch",
    "github.event.workflow_run.pull_requests.*.head.ref",
))
# Commits: fixed when the event fired. After a merge they are what a maintainer merged.
_COMMITS = ("head.sha", "merge_commit_sha", "head_sha", "head_commit.id")
# Numbers only point at PR code in combination with `refs/pull/<n>/...`.
_NUMBERS = tuple(tuple(p.split(".")) for p in (
    "github.event.pull_request.number",
    "github.event.number",
    "github.event.issue.number",
    "github.event.workflow_run.pull_requests.*.number",
))
# Actions that look up the pull request behind an issue comment.
_PR_RESOLVERS = {"xt0rted/pull-request-comment-branch", "alessbell/pull-request-comment-branch"}

# Commands that move git state around or print things; they don't execute the checked-out code.
_INERT_COMMAND = re.compile(
    r"^(?:(?:git|gh|echo|printf|cd|pushd|popd|set|unset|cat|ls|test|\[\[?|if|then|else|elif|fi|for|do|"
    r"done|while|case|esac|true|false|:|mkdir|rm|cp|mv|diff|grep|sed|awk|head|tail|wc|sort|uniq|cut|tr|jq|tee|"
    r"exit|return|shift|readonly|declare)(?:\s|;|$)|[{}()|&;-])"
)
_ASSIGNMENT = re.compile(r"^(?:export\s+|local\s+)?[A-Za-z_][A-Za-z0-9_]*=")
_SUBSHELL = re.compile(r"^[\"']?\$\((.*)")


def _executes(command: str) -> bool:
    """Could this shell command run code from the checkout? (`npm test` yes, `git log` / `X=$(git ...)` no)."""
    rest = command.strip()
    if _ASSIGNMENT.match(rest):
        rest = _ASSIGNMENT.sub("", rest, count=1)
        inner = _SUBSHELL.match(rest)
        if inner is None:
            return False  # a plain value
        rest = inner.group(1).strip()
    if rest.startswith("find ") and "-exec" not in rest and "-ok" not in rest:
        return False
    return not _INERT_COMMAND.match(rest)


_GIT_FETCH = re.compile(r"\bgit\s+(?:fetch|pull|checkout|switch|reset|worktree\s+add|clone)\b")
_GH_PR_CHECKOUT = re.compile(r"\bgh\s+pr\s+checkout\b")
_PULL_REF = re.compile(r"\b(?:refs/)?pull/")
# Steps that stop the job unless the user who triggered it is a maintainer (team member or write access).
_PERMISSION_ACTIONS = {
    "themoddinginquisition/actions-team-membership", "prince-chrismc/check-actor-permissions-action",
    "sushichop/action-repository-permission", "lannonbr/repo-permission-check-action",
    "skjnldsv/check-actor-permission", "actions-cool/check-user-permission", "xt0rted/slash-command-action",
}
_PERMISSION_SCRIPT = re.compile(
    r"getCollaboratorPermissionLevel|collaborators/[^\s/]+/permission|checkMembershipForUserInOrg|"
    r"getMembershipForUserInOrg|/teams/[^\s/]+/memberships/",
    re.IGNORECASE,
)
# A `git fetch` only stores commits; these put fetched code into the working tree.
_MATERIALIZE = re.compile(
    r"\bgit\s+(?:checkout|switch|merge|rebase|cherry-pick|reset|pull|worktree\s+add|am|apply|restore|"
    r"read-tree)\b|\bFETCH_HEAD\b|\bgh\s+pr\s+checkout\b"
)


def _matches(path: tuple[str, ...], patterns: tuple[tuple[str, ...], ...]) -> bool:
    return any(
        len(path) == len(p) and all(a == b or "*" in (a, b) for a, b in zip(path, p, strict=True))
        for p in patterns
    )


def _is_harmless_event_guard(node: Node) -> bool:
    """`github.event_name == 'pull_request'`: whatever follows `&&` only applies to an unprivileged event."""
    if not (isinstance(node, Binary) and node.op == "=="):
        return False
    for side, other in ((node.left, node.right), (node.right, node.left)):
        is_event_name = context_path(side) == ("github", "event_name")
        if is_event_name and isinstance(other, Literal) and isinstance(other.value, str) \
                and other.value.lower() not in PRIVILEGED_TRIGGERS:
            return True
    return False


def _live_paths(node: Node) -> Iterator[tuple[str, ...]]:
    """Context paths that can reach the expression's value under a privileged event."""
    if isinstance(node, Binary):
        if node.op == "&&" and _is_harmless_event_guard(node.left):
            return
        yield from _live_paths(node.left)
        yield from _live_paths(node.right)
    elif isinstance(node, Call):
        for arg in node.args:
            yield from _live_paths(arg)
    else:
        yield from referenced_paths(node)


def _expression_paths(inner: str) -> list[tuple[str, ...]]:
    node = try_parse(inner)
    return expression_paths(inner) if node is None else list(_live_paths(node))


def head_references(text: str, scope: Scope, depth: int = 0) -> list[str]:
    """Context paths in `text` that resolve to the pull request's code, following env vars and step outputs."""
    pull_ref = bool(_PULL_REF.search(text))
    hits: list[str] = []
    for embedded in find_expressions(text):
        for path in _expression_paths(embedded.inner):
            dotted = ".".join(path)
            if _matches(path, _HEAD) or (pull_ref and _matches(path, _NUMBERS)):
                hits.append(dotted)
            elif path[0] == "env" and len(path) > 1 and depth < 3:
                raw = scope.env_values.get(path[1], "")
                hits += [f"{dotted} = {h}" for h in head_references(raw, scope, depth + 1)]
            elif path[0] == "steps" and len(path) > 1:
                uses = scope.step_uses.get(path[1], "").split("@")[0].lower()
                if uses in _PR_RESOLVERS:
                    hits.append(f"{dotted} (from {uses})")
    return hits


def _shell_head_references(line: str, scope: Scope) -> list[str]:
    hits = []
    for name in shell_variables(line):
        raw = scope.env_values.get(name.lower())
        if raw:
            hits += [f"${name} = {h}" for h in head_references(raw, scope)]
    return hits


def _permission_check(job: Job, position: int) -> str | None:
    """A step before `position` that checks the triggering user is a maintainer, described."""
    for step in job.steps[:position]:
        ref = step.uses_ref
        if ref is not None and ref.kind == "remote" and ref.slug in _PERMISSION_ACTIONS:
            return f"`{ref.slug}`"
        script = step.run or (as_text(step.with_.get("script")) if ref is not None and ref.kind == "remote"
                              and ref.slug == "actions/github-script" else None)
        if script and _PERMISSION_SCRIPT.search(script):
            return step.describe()
    return None


def _gate(analysis: Analysis, job: Job, step: Step, position: int) -> str | None:
    found = gate(analysis, None if job.composite else job, step)
    if found is not None and found.kind == SAME_REPO:
        return "same-repo"
    if found is not None:
        return (f"an outsider can't start it alone: {found.reason}; the pull request can still change after a "
                "maintainer let it through, unless the checkout uses the head SHA they saw")
    if analysis.label_gated:
        return ("the workflow only runs when a label is added, which needs triage access; check that the label "
                "is removed afterwards and that the checkout uses the event's head SHA")
    condition = " ".join(c for c in (job.condition, step.condition) if c)
    lowered = condition.lower()
    if "label" in lowered:
        return "the job is gated on a label, but a PR can be updated after it was labelled (time-of-check race)"
    if "author_association" in lowered:
        return "the job is gated on author_association; make sure it excludes CONTRIBUTOR and NONE"
    checker = _permission_check(job, position)
    if checker:
        return (f"{checker} checks that the user who triggered the job is a maintainer; make sure it fails the "
                "job, and note the pull request can still change after they approved it")
    if job.node.get("environment") is not None:
        return "the job uses a deployment environment; this is only safe if it requires a manual approval"
    return None


def _subdirectory(step: Step) -> str | None:
    """The `path:` an actions/checkout step writes to, if it is not the workspace root."""
    ref = step.uses_ref
    if ref is None or ref.kind != "remote" or ref.slug != "actions/checkout":
        return None
    path = (as_text(step.with_.get("path")) or "").strip().strip("/")
    path = path[2:] if path.startswith("./") else path
    return path if path and path not in (".", "${{ github.workspace }}") and "${{" not in path else None


# `python ../tools/x.py`: a script from outside the checkout, run with it as the working directory. Python and
# Node.js look for imports next to the script, not in the working directory.
_OUTSIDE_SCRIPT = re.compile(
    r"(?:^|[;&|]|\b(?:then|do))[ \t]*(?:python3?|node)[ \t]+(?:\.\./|/|\$\{?RUNNER_TEMP\b|\$\{\{\s*runner\.temp)"
    r"[^\s;&|]*\.(?:py|js|mjs|cjs)\b[^\n;&|]*",
    re.MULTILINE,
)


def _runs_in(step: Step, directory: str) -> bool:
    """Whether a step that runs workspace code does so inside `directory` (a checkout of PR code)."""
    if not runs_workspace_code(step):
        return False
    d = re.escape(directory)
    workdir = (as_text(step.node.get("working-directory")) or "").strip().lstrip("./")
    if workdir == directory or workdir.startswith(directory + "/"):
        rest = _OUTSIDE_SCRIPT.sub(" ", step.run or "")
        return not step.run or bool(WORKSPACE_EXEC.search(_COMMENT_LINE.sub("", rest)))
    ref = step.uses_ref
    if ref is not None and ref.kind == "local" and not ref.self_repository:
        return bool(re.match(rf"\./{d}(?:/|$)", ref.raw.strip()))
    run = step.run or ""
    return bool(re.search(
        rf"\b(?:cd|pushd)\s+[\"']?(?:\./)?{d}\b|(?:^|[\s\"'=(])(?:\./)?{d}/[\w.-]|"
        rf"--(?:prefix|cwd|dir|directory|manifest-path|project)[= ][\"']?(?:\./)?{d}\b|"
        rf"\b(?:make|gmake)\b[^\n;&|\"']*\s-C\s*(?:\./)?{d}\b",
        run,
    ))


class UntrustedCheckout(Rule):
    info = RuleInfo(
        id="AA002",
        name="untrusted-checkout",
        title="Privileged workflow checks out pull request code",
        default_severity=Severity.CRITICAL,
        summary="A `pull_request_target`, `workflow_run` or `issue_comment` workflow checks out and runs the code "
                "of an untrusted pull request (a \"pwn request\").",
        hint="Build untrusted code in a separate `pull_request` workflow with no secrets, or never run it here.",
        description=(
            "`pull_request_target`, `workflow_run` and `issue_comment` workflows run in the context of the base "
            "repository: they get its secrets and a GITHUB_TOKEN that can write, even when a fork triggered them. "
            "That is safe as long as they only run trusted code. Once such a workflow checks out the pull "
            "request's head (`ref: ${{ github.event.pull_request.head.sha }}`, `gh pr checkout`, "
            "`refs/pull/<n>/merge`, ...) and then runs anything from it (`npm install`, a Makefile, a local "
            "action, a test suite), the PR author controls code running with those privileges."
        ),
        remediation=(
            "Split the work: build and test untrusted code in a `pull_request` workflow (no secrets, read-only "
            "token), upload the results as an artifact, and do the privileged part (commenting, deploying) in a "
            "separate `workflow_run` workflow that treats the artifact as untrusted data and never executes it.\n\n"
            "If the job only needs to *look at* PR files, check them out into a separate directory, never run "
            "them, and set `persist-credentials: false`. Load the repository's own actions with `uses: $/path` "
            "(github.com, 2026), which takes them from the workflow's commit, not with `./path`, which takes "
            "them from whatever is checked out."
        ),
        references=(
            "https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/",
        ),
    )

    def check(self, analysis: Analysis, options: Options) -> Iterator[Finding]:
        triggers = analysis.triggers
        if triggers is not None and not (triggers & PRIVILEGED_TRIGGERS):
            return
        if triggers is not None and triggers & PRIVILEGED_TRIGGERS == {"workflow_run"} and analysis.upstream_trusted:
            return  # it only follows runs of trusted code: no fork pull request can start it
        doc = analysis.doc
        for job in analysis.jobs:
            for position, step in enumerate(job.steps):
                scope = analysis.scope(step)
                hit = self._checkout(step, scope)
                if hit is None:
                    continue
                where, evidence, same_step = hit
                trusted_runs = {"workflow_run"} if analysis.upstream_trusted else set()
                events = (triggers & PRIVILEGED_TRIGGERS) - trusted_runs if triggers is not None else None
                writer = job.composite or cache_writable(job, events)
                mitigation = _gate(analysis, job, step, position)
                if mitigation == "same-repo":
                    continue
                if self._merged_commit(analysis, job, step, evidence):
                    continue

                later = job.steps[position + 1:]
                directory = _subdirectory(step)
                if directory is not None:
                    runners = [s for s in later if _runs_in(s, directory)]
                    evidence += f" into `{directory}/`"
                else:
                    runners = [s for s in later if runs_workspace_code(s)]
                severity = Severity.CRITICAL if runners or same_step else Severity.HIGH
                details = [f"checks out: {evidence}"]
                if same_step:
                    details.append(f"then runs: `{same_step}` in the same step")
                elif runners:
                    first = runners[0]
                    details.append(f"then runs: {first.describe()} (line {first.position()[0]})")
                    ref = first.uses_ref
                    if ref is not None and ref.kind == "local" and not ref.self_repository:
                        fixed = f"$/{ref.subpath.removeprefix('./')}"
                        details.append(f"`{ref.raw}` is loaded from the checked-out pull request; `uses: {fixed}` "
                                       "would load it from this workflow's own commit")
                else:
                    details.append("no later step obviously runs it, but build tools, post-steps and local "
                                   "actions can still execute checked-out files")
                if mitigation:
                    severity = severity.lowered()
                    details.append(f"mitigation: {mitigation}")
                elif not job.composite and low_value_job(job):
                    severity = severity.lowered()
                    details.append(LOW_VALUE_NOTE if writer else _LOW_VALUE_NO_CACHE)
                if triggers is None:
                    severity = severity.lowered()
                    details.append("this file can be called from other workflows; it is exploitable when the "
                                   "caller runs on pull_request_target, workflow_run or issue_comment")
                events = ", ".join(f"`{t}`" for t in sorted((triggers or frozenset()) & PRIVILEGED_TRIGGERS))
                context = f"This {events} workflow" if events else "This workflow"
                action = " and then runs it" if runners or same_step else ""
                if same_step:
                    sink = f"`{same_step}` in the same step"
                elif runners:
                    sink = f"{runners[0].describe()} (line {runners[0].position()[0]})"
                else:
                    sink = "whatever later reads or executes the checked-out files"
                if not (runners or same_step):
                    confidence, why = Confidence.MEDIUM, "no step was seen executing the checked-out code"
                elif triggers is None:
                    confidence, why = Confidence.MEDIUM, "it depends on which workflows call this file"
                else:
                    confidence, why = Confidence.HIGH, "the checkout and the step that runs it are both explicit"
                yield self.finding(
                    doc,
                    where,
                    severity,
                    f"{context} checks out the pull request's own code{action}. Anyone who can open a pull "
                    "request can execute code with this workflow's secrets and write access (a \"pwn request\").",
                    details,
                    confidence=confidence, confidence_reason=why, data_flow=True,
                    flow=[f"pull request code ({evidence.split('  (')[0]})", f"checked out at line {where[0]}", sink],
                    impact=job_impact(job) if not job.composite else [],
                    cache_writer=writer and (runners or same_step) is not None and bool(runners or same_step),
                )

    def _checkout(self, step: Step, scope: Scope) -> tuple[tuple[int, int], str, str | None] | None:
        """Where the step checks out PR code, the evidence, and any command run after it in the same step."""
        doc = step.doc
        ref = step.uses_ref
        if ref is not None and ref.kind == "remote" and ref.slug == "actions/checkout":
            with_ = step.with_
            repository = as_text(with_.get("repository"))
            for key in ("ref", "repository"):
                value = as_text(with_.get(key))
                if not value:
                    continue
                hits = head_references(value, scope)
                if key == "ref" and hits and not (repository and head_references(repository, scope)) and all(
                        _matches(tuple(h.split(" = ")[-1].split(".")), _BRANCHES) for h in hits):
                    continue  # a branch of this (or a fixed) repository, not the fork's: see _BRANCHES
                if hits:
                    return locate_in(doc, with_, key, value.strip().splitlines()[0]), ", ".join(hits), None
            return None

        run = step.run
        if not run:
            return None
        start = step.position("run")[0]
        commands = [line.strip() for line in run.splitlines()]
        commands = [c for c in commands if c and not c.startswith("#")]
        continued = {i + 1 for i, c in enumerate(commands) if c.endswith("\\")}  # `\` line continuations
        for number, stripped in enumerate(commands):
            line = stripped
            evidence = None
            if _GH_PR_CHECKOUT.search(line):
                evidence = stripped
            elif _GIT_FETCH.search(line):
                hits = head_references(line, scope) + _shell_head_references(line, scope)
                if hits:
                    evidence = f"{stripped}  ({', '.join(hits)})"
                elif _PULL_REF.search(line):
                    evidence = stripped
                if evidence and re.search(r"\bgit\s+fetch\b", line) and not self._materialized(
                        step, commands[number + 1:]):
                    evidence = None  # only fetched into the object store; the working tree is unchanged
            if evidence:
                where = locate(doc, start, stripped, 0, run.count("\n") + 3) or step.position("run")
                chained = [c.strip() for c in re.split(r"&&|\|\||;", line)[1:]]  # `gh pr checkout 1 && make`
                after = next((c for c in chained if c and _executes(c)), None) or next(
                    (c for i, c in enumerate(commands) if i > number and i not in continued and _executes(c)), None)
                return where, evidence, after
        return None

    @staticmethod
    def _merged_commit(analysis: Analysis, job: Job, step: Step, evidence: str) -> bool:
        """A commit checked out only after the pull request was merged: what a maintainer reviewed and merged."""
        if not all(any(h.strip().endswith(c) for c in _COMMITS) for h in evidence.split("  (")[0].split(",")):
            return False
        found = gates_of(analysis).gate(None if job.composite else job, step, merged=False)
        return found is not None and found.kind == SAME_REPO

    @staticmethod
    def _materialized(step: Step, rest: list[str]) -> bool:
        """Whether fetched commits are later put into a working tree: in the rest of this step or a later one."""
        if any(_MATERIALIZE.search(c) for c in rest):
            return True
        later = step.job.steps[step.index + 1:]
        return any(s.run and _MATERIALIZE.search(s.run) for s in later)
