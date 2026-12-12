"""Taint propagation through a workflow.

For every step the analyzer works out which values in scope (`env.*`, `steps.*.outputs.*`, `needs.*.outputs.*`,
`matrix.*`, `inputs.*`) may contain attacker-controlled text and how it got there. Taint moves through:

* `env:` blocks at workflow, job and step level, and writes to `$GITHUB_ENV`;
* step outputs written to `$GITHUB_OUTPUT` (or `::set-output`), github-script results and actions known to
  emit untrusted data (e.g. lists of changed file names);
* job outputs consumed through `needs`, and matrices built from them;
* inputs of local reusable workflows and composite actions, across files (see `analyze_all`).
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

from .expressions import expression_taint, find_expressions
from .guards import link_entry_gates
from .taint import DIFF_EVENTS, EMPTY, Taint, Trust, catalog_taints, through, union
from .workflow import (
    Job,
    Step,
    as_list,
    as_map,
    as_text,
    declared_inputs,
    load_jobs,
    ordered_jobs,
    parse_uses,
    triggers_of,
)
from .yamlio import Document

TaintMap = dict[str, frozenset[Taint]]  # name (lower-case, may be a glob) -> taints
# Finds the file a `uses:` value refers to (a local or fetched action or reusable workflow), if any.
Resolver = Callable[[Document, 'str | None'], 'Path | None']

# Third-party actions whose outputs carry attacker-chosen text: output-name glob and what the text is.
TAINTED_OUTPUT_ACTIONS: dict[str, tuple[str, str]] = {
    # Only the file lists: `any_changed` is true/false, `*_count` a number, `changed_keys` names from the workflow.
    "tj-actions/changed-files": ("*files", "names of files changed by the pull request or push"),
    # Only branch names: `is_default` and `is_tag` are true/false, and tags are pushed by maintainers.
    "tj-actions/branch-names": ("*branch", "branch names, which pull request authors choose"),
    "dorny/paths-filter": ("*_files", "names of files changed by the pull request"),
}

_SHELL_VAR = re.compile(
    r"\$\{?([A-Za-z_][A-Za-z0-9_]*)|\$env:([A-Za-z_][A-Za-z0-9_]*)|%([A-Za-z_][A-Za-z0-9_]*)%", re.IGNORECASE
)
_NAME_ASSIGN = re.compile(r"(?<![$\w-])([A-Za-z_][A-Za-z0-9_-]*)\s*(?:=|<<)")
_SET_OUTPUT_CMD = re.compile(r"::set-output\s+name=([A-Za-z0-9_-]+)::")
_SET_ENV_CMD = re.compile(r"::set-env\s+name=([A-Za-z0-9_-]+)::")
_FILE_VARS = {"github_output", "github_env", "github_path", "github_step_summary", "github_state"}


def shell_variables(text: str) -> list[str]:
    return [a or b or c for a, b, c in _SHELL_VAR.findall(text)]


def lookup(table: TaintMap, name: str) -> frozenset[Taint]:
    if name == "*":
        return union(table.values())
    return union(t for key, t in table.items() if key == name or ("*" in key and fnmatchcase(name, key)))


@dataclass
class Scope:
    triggers: frozenset[str] | None
    env: TaintMap = field(default_factory=dict)
    env_values: dict[str, str] = field(default_factory=dict)  # raw text of env values, by lower-case name
    steps: dict[str, TaintMap] = field(default_factory=dict)
    step_uses: dict[str, str] = field(default_factory=dict)
    needs: dict[str, TaintMap] = field(default_factory=dict)
    matrix: TaintMap = field(default_factory=dict)
    inputs: TaintMap = field(default_factory=dict)
    dispatch_inputs: TaintMap = field(default_factory=dict)
    jobs: dict[str, TaintMap] = field(default_factory=dict)  # `jobs.<id>.outputs` in workflow_call outputs

    def derive(self, **changes) -> Scope:
        return replace(self, **changes)

    def resolve(self, path: tuple[str, ...]) -> frozenset[Taint]:
        root, rest = path[0], path[1:]
        if root == "github":
            if rest[:2] == ("event", "inputs"):
                return lookup(self.dispatch_inputs, rest[2]) if len(rest) > 2 else union(self.dispatch_inputs.values())
            return catalog_taints(path)
        if root == "env":
            return lookup(self.env, rest[0]) if rest else union(self.env.values())
        if root in ("steps", "needs", "jobs"):
            table = {"steps": self.steps, "needs": self.needs, "jobs": self.jobs}[root]
            if not rest:
                return union(union(t.values()) for t in table.values())
            outputs = [t for name, t in table.items() if rest[0] in ("*", name)]
            if len(rest) == 1 or (len(rest) == 2 and rest[1] == "outputs"):
                return union(union(t.values()) for t in outputs)
            if rest[1] != "outputs":
                return EMPTY  # steps.x.outcome, needs.x.result, ...
            return union(lookup(t, rest[2]) for t in outputs)
        if root == "matrix":
            return lookup(self.matrix, rest[0]) if rest else union(self.matrix.values())
        if root == "inputs":
            return lookup(self.inputs, rest[0]) if rest else union(self.inputs.values())
        return EMPTY  # secrets, vars, runner, job, strategy: not attacker-controlled

    def expression(self, inner: str) -> frozenset[Taint]:
        return expression_taint(inner, self.resolve)

    def text(self, value: str | None) -> frozenset[Taint]:
        if not value or "${{" not in value:
            return EMPTY
        return union(self.expression(e.inner) for e in find_expressions(value))

    def shell_vars(self, text: str) -> frozenset[Taint]:
        """Taint of `$NAME` references; exact names only, so an unknown `$GITHUB_ENV` write doesn't taint all."""
        names = {name.lower() for name in shell_variables(text)} - _FILE_VARS
        return union(self.env.get(name, EMPTY) for name in names)


@dataclass
class CallSite:
    target: Path
    inputs: TaintMap
    triggers: frozenset[str] | None
    origin: str  # "path/to/caller.yml:12"
    job: str | None = None  # the calling job's id
    step: int | None = None  # the calling step's index, for a composite action used by a step


@dataclass(eq=False)
class Analysis:
    doc: Document
    jobs: list[Job]
    own_triggers: frozenset[str]
    triggers: frozenset[str] | None  # None when they depend on an unknown caller
    base: Scope
    job_scopes: dict[str, Scope] = field(default_factory=dict)
    step_scopes: dict[tuple[str, int], Scope] = field(default_factory=dict)
    calls: list[CallSite] = field(default_factory=list)
    exports: TaintMap = field(default_factory=dict)  # taint of the document's declared outputs
    resolver: Resolver = field(default=lambda doc, uses: None, repr=False)
    # For a `workflow_run` workflow: the triggers of the workflows it listens to, when all of them were scanned.
    upstream: frozenset[str] | None = None
    # Its only privileged trigger is `pull_request_target: {types: [labeled]}`, directly or through every caller:
    # it runs once someone with triage access adds a label, on the commit they looked at.
    label_gated: bool = False
    gates: Any = field(default=None, repr=False)  # guards.Gates, built on first use

    @property
    def upstream_trusted(self) -> bool:
        """Whether every run that can trigger this `workflow_run` workflow ran trusted code: none of the workflows
        it listens to runs for fork pull requests. Unknown upstream workflows count as untrusted."""
        return self.upstream is not None and not (self.upstream & FORK_RUN_EVENTS)

    def scope(self, step: Step) -> Scope:
        return self.step_scopes.get(step.key, self.job_scopes.get(step.job.id, self.base))

    def job_scope(self, job: Job) -> Scope:
        return self.job_scopes.get(job.id, self.base)

    def steps(self):
        for job in self.jobs:
            yield from job.steps


def _caller_taint(name: str) -> Taint:
    return Taint(f"inputs.{name}", "input supplied by the caller", Trust.CALLER)


def _dispatch_taint(name: str) -> Taint:
    return Taint(f"inputs.{name}", "workflow_dispatch input", Trust.COLLABORATOR, frozenset({"workflow_dispatch"}))


_SAFE_INPUT_TYPES = {"boolean", "number", "choice", "environment"}


def _input_tables(doc: Document, own: frozenset[str], seeds: TaintMap | None) -> tuple[TaintMap, TaintMap]:
    inputs: dict[str, set[Taint]] = {}
    dispatch: dict[str, set[Taint]] = {}
    if doc.kind == "action":
        for name in as_map(doc.data.get("inputs")):
            inputs.setdefault(str(name).lower(), set()).add(_caller_taint(str(name)))
    if "workflow_call" in own:
        for name, kind in declared_inputs(doc.data, "workflow_call").items():
            if kind not in _SAFE_INPUT_TYPES:
                inputs.setdefault(name, set()).add(_caller_taint(name))
    if "workflow_dispatch" in own:
        for name, kind in declared_inputs(doc.data, "workflow_dispatch").items():
            if kind not in _SAFE_INPUT_TYPES:
                inputs.setdefault(name, set()).add(_dispatch_taint(name))
                dispatch.setdefault(name, set()).add(_dispatch_taint(name))
    for name, taints in (seeds or {}).items():
        # A caller in this repository passes tainted data: report that concrete flow, not the generic warning.
        known = {t for t in inputs.get(name, ()) if t.trust is not Trust.CALLER}
        inputs[name] = known | set(taints)
    return ({k: frozenset(v) for k, v in inputs.items()}, {k: frozenset(v) for k, v in dispatch.items()})


def _with_env(scope: Scope, env_node: object) -> Scope:
    if env_node is None:
        return scope
    taints = dict(scope.env)
    values = dict(scope.env_values)
    if isinstance(env_node, str):  # env: ${{ fromJSON(needs.setup.outputs.env) }}
        found = scope.text(env_node)
        if found:
            taints["*"] = taints.get("*", EMPTY) | through(found, "env")
        return scope.derive(env=taints)
    for key, value in as_map(env_node).items():
        name = str(key).lower()
        text = as_text(value) or ""
        found = scope.text(text)
        taints[name] = through(found, f"env.{key}") if found else EMPTY
        values[name] = text
    return scope.derive(env=taints, env_values=values)


def _matrix(job: Job, scope: Scope) -> TaintMap:
    strategy = as_map(job.node.get("strategy"))
    matrix = strategy.get("matrix")
    table: dict[str, set[Taint]] = {}

    def add(name: str, found: frozenset[Taint]) -> None:
        if found:
            table.setdefault(name.lower(), set()).update(through(found, f"matrix.{name}"))

    if isinstance(matrix, str):
        add("*", scope.text(matrix))
    for key, value in as_map(matrix).items():
        if isinstance(value, str):
            add("*" if key in ("include", "exclude") else str(key), scope.text(value))
        elif key in ("include", "exclude"):
            for entry in as_list(value):
                for name, item in as_map(entry).items():
                    add(str(name), scope.text(as_text(item)))
        else:
            for item in as_list(value):
                add(str(key), scope.text(as_text(item)))
    return {k: frozenset(v) for k, v in table.items()}


def _step_effects(step: Step, scope: Scope) -> tuple[TaintMap, TaintMap]:
    """Taint a step writes to its outputs and to `$GITHUB_ENV`."""
    outputs: dict[str, set[Taint]] = {}
    env_writes: dict[str, set[Taint]] = {}
    label = step.id or f"#{step.index + 1}"

    ref = step.uses_ref
    if ref is not None and ref.kind == "remote":
        spec = TAINTED_OUTPUT_ACTIONS.get(ref.slug)
        if spec is not None:
            pattern, description = spec
            outputs[pattern] = {Taint(f"{ref.slug} outputs", description, Trust.EXTERNAL, DIFF_EVENTS)}
        if ref.slug == "actions/github-script":
            found = scope.text(as_text(step.with_.get("script")))
            if found:
                outputs["*"] = set(through(found, f"steps.{label}.outputs.result"))

    run = step.run
    if run:
        whole: frozenset[Taint] | None = None
        for line in run.splitlines():
            to_outputs = "GITHUB_OUTPUT" in line or "::set-output" in line
            to_env = "GITHUB_ENV" in line or "::set-env" in line
            if not (to_outputs or to_env):
                continue
            found = scope.text(line) | scope.shell_vars(line)
            names = _SET_OUTPUT_CMD.findall(line) + _SET_ENV_CMD.findall(line)
            if not names:
                names = [n for n in _NAME_ASSIGN.findall(line) if n.lower() not in _FILE_VARS]
            inferred = False
            if not names or "<<" in line:
                # heredocs and `cat file >> $GITHUB_OUTPUT`: the value comes from elsewhere in the script, so
                # anything tainted in the script may end up here; the flow is a guess, flagged as inferred
                if whole is None:
                    whole = scope.text(run) | scope.shell_vars(run)
                found |= whole
                names = names or ["*"]
                inferred = True
            if not found:
                continue
            for name in names:
                if to_outputs:
                    hop = f"steps.{label}.outputs.{name}"
                    outputs.setdefault(name.lower(), set()).update(through(found, hop, inferred))
                if to_env:
                    env_writes.setdefault(name.lower(), set()).update(through(found, f"$GITHUB_ENV {name}", inferred))
    return ({k: frozenset(v) for k, v in outputs.items()}, {k: frozenset(v) for k, v in env_writes.items()})


def resolve_local(doc: Document, uses: str | None) -> Path | None:
    ref = parse_uses(uses)
    if ref is None or ref.kind != "local":
        return None
    try:
        root = doc.root.resolve()
        candidate = (root / ref.subpath).resolve()
        if not candidate.is_relative_to(root):
            return None  # `uses: ./../../x` must not reach outside the repository
        if candidate.is_dir():
            for name in ("action.yml", "action.yaml"):
                if (candidate / name).is_file():
                    return (candidate / name).resolve()
            return None
        return candidate if candidate.is_file() else None
    except OSError:
        return None


def _record_call(analysis: Analysis, uses: str | None, with_: dict, scope: Scope, line: int,
                 job: str | None = None, step: int | None = None) -> CallSite | None:
    target = analysis.resolver(analysis.doc, uses)
    if target is None:
        return None
    inputs = {}
    for key, value in with_.items():
        found = scope.text(as_text(value))
        if found:
            inputs[str(key).lower()] = found
    call = CallSite(target, inputs, analysis.triggers, f"{analysis.doc.display}:{line}", job, step)
    analysis.calls.append(call)
    return call


def _returned(call: CallSite | None, imports: dict[Path, TaintMap], hop: str,
              triggers: frozenset[str] | None) -> TaintMap:
    """The callee's outputs as seen by this call site: `hop` is formatted with each output name."""
    if call is None:
        return {}
    table: TaintMap = {}
    for name, taints in imports.get(call.target, {}).items():
        back = frozenset(
            _bind(left, triggers).through(hop.format(name=name))
            for taint in taints if (left := taint.leave(call.origin)) is not None
        )
        if back:
            table[name] = back
    return table


def _exports(doc: Document, final_scope: Scope | None, jobs: dict[str, TaintMap]) -> TaintMap:
    """Taint of a composite action's `outputs` or a reusable workflow's `on.workflow_call.outputs`."""
    if doc.kind == "action":
        declared = as_map(doc.data.get("outputs"))
        scope = final_scope
    else:
        declared = as_map(as_map(as_map(doc.data.get("on")).get("workflow_call")).get("outputs"))
        scope = Scope(triggers=None, jobs=jobs)
    if scope is None:
        return {}
    table: TaintMap = {}
    for name, spec in declared.items():
        found = scope.text(as_text(as_map(spec).get("value")))
        if found:
            table[str(name).lower()] = found
    return table


def analyze_document(doc: Document, seeds: TaintMap | None = None,
                     caller_triggers: frozenset[str] | None = None, has_callers: bool = False,
                     imports: dict[Path, TaintMap] | None = None, resolver: Resolver | None = None) -> Analysis:
    imports = imports or {}
    jobs = load_jobs(doc)
    if doc.kind == "workflow":
        own = triggers_of(doc.data)
        if "workflow_call" in own:
            triggers = ((own - {"workflow_call"}) | caller_triggers) if has_callers and caller_triggers is not None \
                else None
        else:
            triggers = own
    else:
        own = frozenset()
        triggers = caller_triggers if has_callers else None

    inputs, dispatch = _input_tables(doc, own, seeds)
    base = Scope(triggers=triggers, inputs=inputs, dispatch_inputs=dispatch)
    if doc.kind == "workflow":
        base = _with_env(base, doc.data.get("env"))
    analysis = Analysis(doc, jobs, own, triggers, base, resolver=resolver or resolve_local)

    job_outputs: dict[str, TaintMap] = {}  # as seen through `needs`
    jobs_context: dict[str, TaintMap] = {}  # as seen through `jobs` in `on.workflow_call.outputs`
    final_scope: Scope | None = None
    for job in ordered_jobs(jobs):
        scope = base.derive(needs={n.lower(): job_outputs.get(n.lower(), {}) for n in job.needs})
        scope = scope.derive(matrix=_matrix(job, scope))
        if not job.composite:
            scope = _with_env(scope, job.node.get("env"))
        analysis.job_scopes[job.id] = scope

        if job.uses:
            call = _record_call(analysis, job.uses, job.with_, scope, job.position("uses")[0], job.id)
            job_outputs[job.id.lower()] = _returned(call, imports, f"needs.{job.id}.outputs.{{name}}", triggers)
            jobs_context[job.id.lower()] = _returned(call, imports, f"jobs.{job.id}.outputs.{{name}}", triggers)
            continue

        outputs: dict[str, TaintMap] = {}
        uses_by_id: dict[str, str] = {}
        written_env: dict[str, frozenset[Taint]] = {}
        for step in job.steps:
            step_scope = scope.derive(steps=dict(outputs), step_uses=dict(uses_by_id))
            if written_env:
                merged = dict(step_scope.env)
                for name, found in written_env.items():
                    merged[name] = merged.get(name, EMPTY) | found
                step_scope = step_scope.derive(env=merged)
            step_scope = _with_env(step_scope, step.node.get("env"))
            analysis.step_scopes[step.key] = step_scope

            step_outputs, env_writes = _step_effects(step, step_scope)
            if step.uses:
                call = _record_call(analysis, step.uses, step.with_, step_scope, step.position("uses")[0],
                                    job.id, step.index)
                label = step.id or f"#{step.index + 1}"
                for name, found in _returned(call, imports, f"steps.{label}.outputs.{{name}}", triggers).items():
                    step_outputs = {**step_outputs, name: step_outputs.get(name, EMPTY) | found}
            if step.id:
                outputs[step.id.lower()] = step_outputs
                uses_by_id[step.id.lower()] = step.uses or ""
            for name, found in env_writes.items():
                written_env[name] = written_env.get(name, EMPTY) | found

        final = scope.derive(steps=outputs, step_uses=uses_by_id)
        final_scope = final
        declared = as_map(job.node.get("outputs"))
        job_outputs[job.id.lower()] = {
            str(name).lower(): through(found, f"needs.{job.id}.outputs.{name}")
            for name, value in declared.items()
            if (found := final.text(as_text(value)))
        }
        jobs_context[job.id.lower()] = {
            str(name).lower(): through(found, f"jobs.{job.id}.outputs.{name}")
            for name, value in declared.items()
            if (found := final.text(as_text(value)))
        }
    analysis.exports = _exports(doc, final_scope if doc.kind == "action" else None, jobs_context)
    return analysis


def _bind(taint: Taint, triggers: frozenset[str] | None) -> Taint:
    """Narrow an external taint's events to the caller's triggers as it crosses into a callee."""
    if taint.trust is not Trust.EXTERNAL or triggers is None:
        return taint
    events = taint.events & triggers if taint.events is not None else triggers
    return replace(taint, events=frozenset(events), bound=True)


# Events whose runs execute (or report on) a fork pull request's code, and `workflow_run` chains, which may.
FORK_RUN_EVENTS = frozenset({
    "pull_request", "pull_request_review", "pull_request_review_comment", "workflow_run",
})


def _link_upstream(analyses: dict[Path, Analysis]) -> None:
    """Fill in `Analysis.upstream` for `workflow_run` workflows whose upstream workflows were all scanned."""
    by_name: dict[str, list[Analysis]] = {}
    for analysis in analyses.values():
        if analysis.doc.kind != "workflow":
            continue
        name = as_text(analysis.doc.data.get("name"))
        # A workflow without `name:` is listed by its path, e.g. `.github/workflows/build.yml`.
        keys = {name.strip()} if name else {analysis.doc.path.as_posix()}
        keys |= {str(analysis.doc.path.as_posix()).split("/.github/workflows/")[-1]}
        for key in keys:
            by_name.setdefault(key, []).append(analysis)
    for analysis in analyses.values():
        if "workflow_run" not in analysis.own_triggers:
            continue
        listed = as_map(as_map(analysis.doc.data.get("on")).get("workflow_run")).get("workflows")
        names = [str(n).strip() for n in (listed if isinstance(listed, list) else [listed]) if n is not None]
        found: set[str] = set()
        for name in names:
            matches = by_name.get(name)
            if not matches or any(m.triggers is None for m in matches):
                break
            for match in matches:
                found |= match.triggers or frozenset()
        else:
            if names:
                analysis.upstream = frozenset(found)


_PRIVILEGED = frozenset({"pull_request_target", "workflow_run", "issue_comment"})


def _labeled_only(analysis: Analysis) -> bool:
    if analysis.own_triggers & _PRIVILEGED != {"pull_request_target"}:
        return False
    types = as_map(as_map(analysis.doc.data.get("on")).get("pull_request_target")).get("types")
    names = {str(t).strip().lower() for t in (types if isinstance(types, list) else [types]) if t is not None}
    return bool(names) and names <= {"labeled"}


def _link_label_gates(analyses: dict[Path, Analysis]) -> None:
    """Fill in `Analysis.label_gated`, following reusable-workflow calls down from label-gated callers."""
    # Only callers that can bring in a privileged event matter (unknown triggers might).
    callers: dict[Path, list[Path]] = {}
    for path, analysis in analyses.items():
        for call in analysis.calls:
            if call.target in analyses and (call.triggers is None or call.triggers & _PRIVILEGED):
                callers.setdefault(call.target, []).append(path)
    gated = {path: _labeled_only(a) for path, a in analyses.items()}
    for _ in range(8):  # call depth is bounded
        changed = False
        for path, sources in callers.items():
            own = analyses[path].own_triggers - {"workflow_call"}
            value = gated[path] or (not (own & _PRIVILEGED) and all(gated[s] for s in sources))
            if value != gated[path]:
                gated[path], changed = value, True
        if not changed:
            break
    for path, analysis in analyses.items():
        analysis.label_gated = gated[path]


def analyze_all(docs: list[Document], max_rounds: int = 8, resolver: Resolver | None = None) -> dict[Path, Analysis]:
    """Analyze every document, feeding taint between callers and callees until nothing changes.

    Taint flows into callees through `with:` inputs (seeds, with the callers' triggers) and back out of them
    through their declared outputs (exports). Each round re-analyzes every document with what the previous round
    learned; call depth is bounded, so this reaches a fixed point within a few rounds.
    """
    by_path = {doc.path: doc for doc in docs}
    seeds: dict[Path, TaintMap] = {}
    caller_triggers: dict[Path, frozenset[str] | None] = {}
    exports: dict[Path, TaintMap] = {}
    analyses: dict[Path, Analysis] = {}

    for _ in range(max_rounds):
        analyses = {
            path: analyze_document(doc, seeds.get(path), caller_triggers.get(path), path in caller_triggers,
                                   imports=exports, resolver=resolver)
            for path, doc in by_path.items()
        }
        new_seeds: dict[Path, dict[str, set[Taint]]] = {}
        known: dict[Path, set[str]] = {}
        unknown: set[Path] = set()
        for analysis in analyses.values():
            for call in analysis.calls:
                if call.target not in by_path:
                    continue
                if call.triggers is None:
                    unknown.add(call.target)
                else:
                    known.setdefault(call.target, set()).update(call.triggers)
                table = new_seeds.setdefault(call.target, {})
                for name, taints in call.inputs.items():
                    table.setdefault(name, set()).update(
                        _bind(t, call.triggers).through(f"inputs.{name} (from {call.origin})").enter(call.origin)
                        for t in taints
                    )
        frozen_seeds = {p: {k: frozenset(v) for k, v in t.items()} for p, t in new_seeds.items()}
        new_triggers: dict[Path, frozenset[str] | None] = {
            path: None if path in unknown else frozenset(known.get(path, ()))
            for path in set(known) | unknown
        }
        new_exports = {path: analysis.exports for path, analysis in analyses.items() if analysis.exports}
        if frozen_seeds == seeds and new_triggers == caller_triggers and new_exports == exports:
            break
        seeds, caller_triggers, exports = frozen_seeds, new_triggers, new_exports
    _link_upstream(analyses)
    _link_label_gates(analyses)
    link_entry_gates(analyses)
    return analyses
