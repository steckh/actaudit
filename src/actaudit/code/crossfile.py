"""Following Python calls across files.

Each file's analysis exports, per function, which parameters reach which dangerous calls (directly or through
helpers in that file), and which calls into other modules pass tainted data or parameters on. This module links
those exports: a view in `app/views.py` that passes `request.form["name"]` to `UserDAO.create()` in
`app/dao/users.py`, where the name is formatted into SQL, is reported at the query, with the path through both.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from ..models import Finding
from . import python
from .rules import CODE_RULES, Context, PythonDataFlowRule
from .sources import FileResult, Snippets

MAX_DEPTH = 5  # modules a flow is followed into, past the one holding the source


@dataclass
class _Module:
    display: str
    export: python.Export
    snippets: dict[int, str]


def _index(results: Iterable[FileResult]) -> dict[str, _Module]:
    """Modules by every dotted name they may be imported as: `src/app/x.py` is `src.app.x`, `app.x` and `x`."""
    names: dict[str, _Module | None] = {}
    for result in results:
        if result.export is None:
            continue
        module = _Module(result.display, result.export, result.snippets)
        parts = result.export.module.split(".")
        if parts and parts[-1] == "__init__":
            parts = parts[:-1]
        for start in range(len(parts)):
            name = ".".join(parts[start:])
            if name:
                # a name two modules share is ambiguous: neither is followed through it
                names[name] = module if name not in names or names[name] is module else None
    return {name: module for name, module in names.items() if module is not None}


def _resolve(callee: str, index: dict[str, _Module]) -> tuple[_Module, str] | None:
    parts = callee.split(".")
    for cut in range(len(parts) - 1, 0, -1):
        module = index.get(".".join(parts[:cut]))
        function = ".".join(parts[cut:])
        if module is not None and function in module.export.params:
            return module, function
    return None


def _bind(params: list[str], call: python.ExportedCall) -> dict[str, python.Arg]:
    names = params[1:] if params and params[0] in ("self", "cls") and len(call.args) < len(params) else params
    bound = dict(zip(names, call.args, strict=False))
    bound.update({k: v for k, v in call.kwargs.items() if k in params})
    return bound


def link(results: list[FileResult]) -> list[Finding]:
    index = _index(results)
    if not index:
        return []
    rules = {rule.info.id: rule for rule in CODE_RULES if isinstance(rule, PythonDataFlowRule)}
    best: dict[tuple[str, str, int, int], tuple[int, Finding]] = {}
    # (module, function, what each parameter receives, path so far)
    frontier: list[tuple[_Module, str, dict[str, python.Flow], tuple[str, ...], int]] = []
    for result in results:
        if result.export is None:
            continue
        for function, calls in result.export.calls.items():
            for call in calls:
                target = _resolve(call.callee, index)
                if target is None:
                    continue
                tainted = {p: python.Flow(frozenset(python.Source(f"{s.label} in {result.display}", s.trust, s.line)
                                                    for s in a.sources), a.sql)
                           for p, a in _bind(target[0].export.params[target[1]], call).items() if a.sources or a.sql}
                if tainted:
                    hop = f"{result.display}:{call.line} {function or 'module'}() calls {call.callee}()"
                    frontier.append((target[0], target[1], tainted, (*call.via, hop), 1))
    seen: set[tuple[str, str, frozenset[str]]] = set()
    while frontier:
        module, function, tainted, via, depth = frontier.pop()
        key = (module.display, function, frozenset(tainted))
        if key in seen or depth > MAX_DEPTH:
            continue
        seen.add(key)
        for item in module.export.hits.get(function, []):
            flows = [tainted[p] for p in item.hit.value.params if p in tainted]
            if item.hit.pending:
                flows = [f for f in flows if f.sql]
            sources = sorted({s for f in flows for s in f.sources}, key=lambda s: (s.line, s.label))
            rule = rules.get(item.hit.rule)
            if not sources or rule is None:
                continue  # a formatted query of unknown origin: the file that builds it reports nothing more
            finding = rule.build(Snippets(module.display, module.snippets), item.hit, sources,
                                 [*via, *item.via], Context())
            spot = (finding.rule_id, finding.location.path, finding.location.line, finding.location.column)
            strength = python._strength(sources)
            if spot not in best or strength > best[spot][0]:
                best[spot] = (strength, finding)
        for call in module.export.calls.get(function, []):
            target = _resolve(call.callee, index)
            if target is None:
                continue
            passed: dict[str, python.Flow] = {}
            for param, arg in _bind(target[0].export.params[target[1]], call).items():
                if not arg.params & tainted.keys():
                    continue
                flow = python.Flow(frozenset(arg.sources), arg.sql)
                for p in arg.params & tainted.keys():
                    flow = flow | tainted[p]
                if flow.sources:
                    passed[param] = flow
            if passed:
                hop = f"{module.display}:{call.line} {function}() calls {call.callee}()"
                frontier.append((target[0], target[1], passed, (*via, *call.via, hop),
                                 depth + (target[0] is not module)))
    return [finding for _, finding in best.values()]
