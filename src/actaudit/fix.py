"""`actaudit fix`: rewrite template injections (AA001) in `run:` scripts to pass the value through `env:`.

Only edits that keep the script's behaviour for every harmless value are applied:

* an expression inside a double-quoted string, an unquoted heredoc or a comment becomes `${NAME}` (bash/sh) or
  `${env:NAME}` (PowerShell), and the step gets `env: {NAME: <the original expression>}`;
* everything else (unquoted words, single quotes, `$(( ))`, unknown shells, github-script) is listed for review
  with a suggested change, because quoting it differently could change how the script splits or parses the value.

The file is edited as text, so comments, quoting and indentation elsewhere are untouched. Before anything is
written, every changed file is parsed again and must equal the original with exactly the intended changes, and a
rescan must show the fixed injections gone and no new finding. Permissions and every other setting are left alone.
"""

from __future__ import annotations

import copy
import difflib
import re
import tempfile
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ruamel.yaml import YAML

from .analysis import Analysis
from .expressions import Embedded, find_expressions
from .models import Severity
from .rules.env_injection import DANGEROUS_VARIABLES
from .scanner import ScanResult, scan
from .workflow import Step, as_map, as_text
from .yamlio import Document, locate

# --- shell lexing ----------------------------------------------------------------------------------------------

SAFE_CONTEXTS = frozenset({"double-quoted", "heredoc", "comment"})


@dataclass
class _Frame:
    kind: str  # normal, sub, double, single, backtick, arith, comment, heredoc, heredoc-quoted, here-double ...
    depth: int = 0  # parentheses opened inside a `normal`/`sub`/`arith` frame
    delimiter: str = ""  # heredocs
    strip_tabs: bool = False


_HEREDOC = re.compile(r"<<(-?)[ \t]*(?:'([^'\n]*)'|\"([^\"\n]*)\"|\\?([^\s;|&<>()]+))")


def _mask(script: str, spans: list[Embedded]) -> str:
    """Replace each `${{ }}` with neutral characters of the same length, so its quotes don't confuse the lexer."""
    chars = list(script)
    for embedded in spans:
        chars[embedded.start:embedded.end] = "x" * (embedded.end - embedded.start)
    return "".join(chars)


def _line_at(text: str, index: int) -> str:
    end = text.find("\n", index)
    return text[index:] if end < 0 else text[index:end]


def sh_contexts(script: str, spans: list[Embedded]) -> list[str]:
    """The quoting context of each span in a POSIX shell script."""
    text = _mask(script, spans)
    starts = sorted((e.start, n) for n, e in enumerate(spans))
    result = ["other"] * len(spans)
    stack = [_Frame("normal")]
    pending: list[_Frame] = []  # heredocs whose bodies start at the next newline
    i, next_start = 0, 0

    def context(frame: _Frame) -> str:
        return {"double": "double-quoted", "heredoc": "heredoc", "comment": "comment", "single": "single-quoted",
                "normal": "unquoted", "sub": "unquoted", "heredoc-quoted": "quoted-heredoc",
                "arith": "arithmetic", "backtick": "backticks"}.get(frame.kind, "other")

    while i <= len(text):
        while next_start < len(starts) and starts[next_start][0] <= i:
            result[starts[next_start][1]] = context(stack[-1]) if starts[next_start][0] == i else "other"
            next_start += 1
        if i == len(text):
            break
        frame, c = stack[-1], text[i]
        if frame.kind in ("heredoc", "heredoc-quoted") and (i == 0 or text[i - 1] == "\n"):
            line = _line_at(text, i)
            if (line.lstrip("\t") if frame.strip_tabs else line) == frame.delimiter:
                stack.pop()
                i += len(line)
                continue
        if c == "\n" and frame.kind in ("normal", "sub") and pending:
            stack += reversed(pending)  # the first heredoc's body comes first
            pending = []
            i += 1
            continue
        if frame.kind in ("normal", "sub"):
            if c == "\\":
                i += 2
                continue
            if c == "'":
                stack.append(_Frame("single"))
            elif c == '"':
                stack.append(_Frame("double"))
            elif c == "`":
                stack.append(_Frame("backtick"))
            elif c == "#" and (i == 0 or text[i - 1] in " \t\n;|&("):
                stack.append(_Frame("comment"))
            elif text.startswith("$((", i):
                stack.append(_Frame("arith"))
                i += 3
                continue
            elif text.startswith("$(", i):
                stack.append(_Frame("sub"))
                i += 2
                continue
            elif text.startswith("<<", i) and not text.startswith("<<<", i):
                match = _HEREDOC.match(text, i)
                if match:
                    quoted = match.group(4) is None or text[match.start(4) - 1] == "\\"
                    word = next(g for g in match.group(2, 3, 4) if g is not None)
                    pending.append(_Frame("heredoc-quoted" if quoted else "heredoc", delimiter=word,
                                          strip_tabs=bool(match.group(1))))
                    i = match.end()
                    continue
            elif c == "(":
                frame.depth += 1
            elif c == ")":
                if frame.depth:
                    frame.depth -= 1
                elif frame.kind == "sub":
                    stack.pop()
        elif frame.kind == "single":
            if c == "'":
                stack.pop()
        elif frame.kind in ("double", "heredoc"):
            if c == "\\":
                i += 2
                continue
            if c == '"' and frame.kind == "double":
                stack.pop()
            elif text.startswith("$((", i):
                stack.append(_Frame("arith"))
                i += 3
                continue
            elif text.startswith("$(", i):
                stack.append(_Frame("sub"))
                i += 2
                continue
            elif c == "`":
                stack.append(_Frame("backtick"))
        elif frame.kind == "backtick":
            if c == "\\":
                i += 2
                continue
            if c == "`":
                stack.pop()
        elif frame.kind == "arith":
            if c == "(":
                frame.depth += 1
            elif c == ")":
                if frame.depth:
                    frame.depth -= 1
                elif text.startswith("))", i):
                    stack.pop()
                    i += 2
                    continue
        elif frame.kind == "comment" and c == "\n":
            stack.pop()
            continue  # the newline still ends the command (and may start heredoc bodies)
        i += 1
    return result


def pwsh_contexts(script: str, spans: list[Embedded]) -> list[str]:
    """The quoting context of each span in a PowerShell script."""
    text = _mask(script, spans)
    starts = sorted((e.start, n) for n, e in enumerate(spans))
    result = ["other"] * len(spans)
    stack = [_Frame("normal")]
    i, next_start = 0, 0
    names = {"double": "double-quoted", "here-double": "double-quoted", "comment": "comment",
             "single": "single-quoted", "here-single": "single-quoted", "normal": "unquoted", "sub": "unquoted"}
    while i <= len(text):
        while next_start < len(starts) and starts[next_start][0] <= i:
            kind = stack[-1].kind
            result[starts[next_start][1]] = names.get(kind, "other") if starts[next_start][0] == i else "other"
            next_start += 1
        if i == len(text):
            break
        frame, c = stack[-1], text[i]
        if frame.kind in ("normal", "sub"):
            if c == "`":
                i += 2
                continue
            if text.startswith('@"', i) and text[i + 2:i + 3] in ("\n", "\r"):
                stack.append(_Frame("here-double"))
                i += 2
                continue
            if text.startswith("@'", i) and text[i + 2:i + 3] in ("\n", "\r"):
                stack.append(_Frame("here-single"))
                i += 2
                continue
            if text.startswith("<#", i):
                stack.append(_Frame("block-comment"))
            elif c == "'":
                stack.append(_Frame("single"))
            elif c == '"':
                stack.append(_Frame("double"))
            elif c == "#" and (i == 0 or text[i - 1] in " \t\n;|&({"):
                stack.append(_Frame("comment"))
            elif text.startswith("$(", i):
                stack.append(_Frame("sub"))
                i += 2
                continue
            elif c == "(":
                frame.depth += 1
            elif c == ")":
                if frame.depth:
                    frame.depth -= 1
                elif frame.kind == "sub":
                    stack.pop()
        elif frame.kind == "single":
            if c == "'":
                if text.startswith("''", i):
                    i += 2
                    continue
                stack.pop()
        elif frame.kind in ("double", "here-double"):
            if c == "`":
                i += 2
                continue
            if frame.kind == "double" and c == '"':
                if text.startswith('""', i):
                    i += 2
                    continue
                stack.pop()
            elif frame.kind == "here-double" and text.startswith('\n"@', i):
                stack.pop()
                i += 3
                continue
            elif text.startswith("$(", i):
                stack.append(_Frame("sub"))
                i += 2
                continue
        elif frame.kind == "here-single":
            if text.startswith("\n'@", i):
                stack.pop()
                i += 3
                continue
        elif frame.kind == "block-comment":
            if text.startswith("#>", i):
                stack.pop()
                i += 2
                continue
        elif frame.kind == "comment" and c == "\n":
            stack.pop()
        i += 1
    return result


# --- choosing the shell and the variable name ------------------------------------------------------------------

_POSIX = frozenset({"bash", "sh", "dash", "zsh", "ksh"})


def step_shell(step: Step) -> str | None:
    """"sh" for POSIX shells, "pwsh" for PowerShell, None when it can't be told or is something else."""
    def shell_of(node: Any) -> str | None:
        return as_text(as_map(as_map(as_map(node).get("defaults")).get("run")).get("shell"))

    shell = as_text(step.node.get("shell")) or (None if step.job.composite else shell_of(step.job.node)) or \
        (None if step.job.composite else shell_of(step.doc.data))
    if shell is None:
        if step.job.composite:
            return None  # composite steps must name their shell; without it the file is invalid anyway
        runs_on = step.job.node.get("runs-on")
        if isinstance(runs_on, dict):
            runs_on = runs_on.get("labels")
        labels = [str(as_text(v)).lower() for v in ([runs_on] if isinstance(runs_on, str) else runs_on or [])]
        if not labels or any("${{" in label for label in labels):
            return None  # e.g. `runs-on: ${{ matrix.os }}`: the shell differs per runner
        if any("windows" in label for label in labels):
            return "pwsh"
        if any(label.startswith(("ubuntu", "macos")) or label == "linux" for label in labels):
            return "sh"
        return None
    program = Path(shell.split()[0].strip()).name.lower().removesuffix(".exe")
    if program in _POSIX:
        return "sh"
    if program in ("pwsh", "powershell"):
        return "pwsh"
    return None


_PREFIXES = {"github", "event", "inputs", "env", "vars", "steps", "outputs", "needs", "matrix", "jobs", "result"}
_RESERVED = {"PATH", "HOME", "SHELL", "USER", "PWD", "OLDPWD", "IFS", "LANG", "TERM", "TMPDIR", "TEMP", "TMP", "CI",
             "HOSTNAME", "PS1", "PS4", "PROMPT_COMMAND", "SHELLOPTS", "BASHOPTS", "CDPATH", "GLOBIGNORE", "OPTIND",
             "OPTARG", "RANDOM", "SECONDS", "LINENO", "UID", "EUID", "GROUPS", "VALUE"}


def _mentions(name: str, script: str) -> bool:
    """Whether the script already uses a variable called `name` ($NAME, ${NAME}, $env:NAME, ${env:NAME})."""
    pattern = r"(?:\$\{?|\$env:|\$\{env:)" + re.escape(name) + r"\b"
    return re.search(pattern, script, re.IGNORECASE) is not None


def _base_name(inner: str) -> str:
    if not re.fullmatch(r"[A-Za-z_][\w.\-*]*(?:\[[^\]]*\][\w.\-*]*)*", inner):
        return "UNTRUSTED_VALUE"
    segments = [s for s in re.split(r"[.\[\]'\"]+", inner) if s and s != "*"]
    meaningful = [s for s in segments if s.lower() not in _PREFIXES] or segments[-1:]
    meaningful = [s for n, s in enumerate(meaningful) if n == 0 or s.lower() != meaningful[n - 1].lower()]
    name = re.sub(r"[^A-Z0-9]+", "_", "_".join(meaningful[-2:]).upper()).strip("_") or "UNTRUSTED_VALUE"
    if name[0].isdigit():
        name = "V_" + name
    if name in _RESERVED or name in DANGEROUS_VARIABLES or name.startswith(("GITHUB_", "RUNNER_", "ACTIONS_",
                                                                            "INPUT_", "STATE_")):
        name = "UNTRUSTED_" + name
    return name


def _env_keys(*nodes: Any) -> set[str]:
    return {str(k).upper() for node in nodes for k in as_map(node)}


# --- planning --------------------------------------------------------------------------------------------------


@dataclass
class Review:
    path: str
    line: int
    column: int
    expression: str
    reason: str
    suggestion: str = ""


@dataclass
class StepFix:
    step: Step
    run: str  # the script after the fix
    env: dict[str, str]  # variables to add: name -> original expression
    replacements: dict[int, str]  # offset of each rewritten `${{ }}` in the original script -> its replacement

    @property
    def replaced(self) -> int:
        return len(self.replacements)


@dataclass
class FilePlan:
    doc: Document
    text: str  # original file text
    new_text: str = ""
    steps: list[StepFix] = field(default_factory=list)
    reviews: list[Review] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)

    @property
    def replaced(self) -> int:
        return sum(s.replaced for s in self.steps)

    def diff(self) -> str:
        """The change for display. Credentials in the context lines are masked, so it isn't for `git apply`."""
        name = self.doc.display
        return self.doc.mask("".join(difflib.unified_diff(self.text.splitlines(keepends=True),
                                                          self.new_text.splitlines(keepends=True),
                                                          f"a/{name}", f"b/{name}")))


@dataclass
class FixResult:
    plans: list[FilePlan]
    errors: list[str] = field(default_factory=list)
    verified: bool = False
    removed: int = 0  # template injection findings the rescan no longer reports

    @property
    def changed(self) -> list[FilePlan]:
        return [p for p in self.plans if p.steps and not p.problems]

    @property
    def reviews(self) -> list[Review]:
        return [r for p in self.plans for r in p.reviews]


# Contexts that can't be rewritten without possibly changing behaviour: (why, suggested replacement or "").
_SUGGESTION = {
    "unquoted": ("it is not in quotes: quoting it changes how the shell splits the value into words",
                 '"{var}"'),
    "single-quoted": ("it is inside single quotes, so the variable must be spliced in", "'\"{var}\"'"),
    "quoted-heredoc": ("it is inside a quoted heredoc (<<'EOF'), where variables aren't expanded and a line "
                       "matching the delimiter ends it early; write the value with printf '%s\\n' instead",
                       "printf '%s\\n' \"{var}\""),
    "arithmetic": ("it is inside $(( )), where a variable's value is evaluated as arithmetic; validate that it "
                   "is a number first", ""),
    "backticks": ("it is inside backticks; rewrite them as $( ) and quote the variable", ""),
}


def _reference(shell: str, name: str, context: str) -> str:
    if shell == "pwsh":
        return f"$env:{name}" if context == "comment" else f"${{env:{name}}}"
    return f"${{{name}}}"


def _plan_step(analysis: Analysis, step: Step, wanted: set[tuple[int, int]], plan: FilePlan) -> None:
    doc = analysis.doc
    run = step.node.get("run")
    if not isinstance(run, str):
        return
    start = step.position("run")[0]
    embedded = find_expressions(run)
    seen: Counter[str] = Counter()
    targets: list[tuple[Embedded, tuple[int, int]]] = []
    for item in embedded:
        occurrence = seen[item.raw]
        seen[item.raw] += 1
        where = locate(doc, start, item.raw, occurrence, run.count("\n") + 3)
        if where is not None and where in wanted:
            targets.append((item, where))
    if not targets:
        return

    def review(item: Embedded, where: tuple[int, int], reason: str, suggestion: str = "") -> None:
        plan.reviews.append(Review(doc.display, where[0], where[1], item.raw, reason, suggestion))

    shell = step_shell(step)
    flow = getattr(getattr(step.node, "fa", None), "flow_style", lambda: False)()
    if shell is None or flow:
        why = "the step's mapping is written in flow style `{...}`" if flow else \
            "the shell can't be determined (set `shell:` on the step or `defaults.run.shell`)"
        for item, where in targets:
            review(item, where, why)
        return
    contexts = (sh_contexts if shell == "sh" else pwsh_contexts)(run, [item for item, _ in targets])

    env = step.node.get("env")
    if "env" in step.node and (not isinstance(env, dict) or not env or
                               getattr(getattr(env, "fa", None), "flow_style", lambda: True)()):
        for item, where in targets:
            review(item, where, "the step's `env:` is not a block mapping, so a variable can't be added safely")
        return
    existing = {str(k): as_text(v) for k, v in as_map(env).items()}
    taken = _env_keys(env, step.job.node.get("env"), doc.data.get("env") if not step.job.composite else None)
    chosen: dict[str, str] = {}  # expression -> variable name

    def name_for(item: Embedded) -> str:
        if item.raw in chosen:
            return chosen[item.raw]
        for key, value in existing.items():
            if value is not None and value.strip() == item.raw.strip():
                chosen[item.raw] = key  # the step already has it in env
                return key
        base = _base_name(item.inner)
        name, n = base, 1
        while name.upper() in taken or name in chosen.values() or _mentions(name, run):
            n += 1
            name = f"{base}_{n}"
        chosen[item.raw] = name
        return name

    pieces, last = [], 0
    replacements: dict[int, str] = {}
    applied: set[str] = set()
    for (item, where), context in sorted(zip(targets, contexts, strict=True), key=lambda t: t[0][0].start):
        if context not in SAFE_CONTEXTS:
            reason, template = _SUGGESTION.get(context, ("its context in the script is too complex to rewrite "
                                                         "automatically", ""))
            var = _reference(shell, name_for(item), "double-quoted") if template else ""
            review(item, where, reason, template.format(var=var) if template else "")
            continue
        name = name_for(item)
        applied.add(name)
        replacements[item.start] = _reference(shell, name, context)
        pieces += [run[last:item.start], replacements[item.start]]
        last = item.end
    if not replacements:
        return
    additions = {name: raw for raw, name in chosen.items() if name in applied and name not in existing}
    plan.steps.append(StepFix(step, "".join(pieces) + run[last:], additions, replacements))


# --- editing the text ------------------------------------------------------------------------------------------


def _yaml_value(raw: str) -> str:
    """The expression as a YAML scalar: plain when that is unambiguous, otherwise single-quoted."""
    if ": " in raw or " #" in raw or raw.endswith(":") or "\n" in raw:
        return "'" + raw.replace("'", "''") + "'"
    return raw


def read_source(path: Path) -> str:
    """The file's text with its line endings untouched (no newline translation), without a BOM."""
    return path.read_bytes().decode("utf-8-sig")


def _newline(text: str) -> str:
    return "\r\n" if "\r\n" in text else "\n"


def _render(plan: FilePlan) -> str:
    lines = plan.text.splitlines(keepends=True)
    eol = _newline(plan.text)
    replacements: dict[int, list[tuple[int, str, str]]] = {}
    insertions: list[tuple[int, list[str]]] = []  # (insert before this 0-based line index, lines)
    for fix in plan.steps:
        run = fix.step.node["run"]
        start = fix.step.position("run")[0]
        seen: Counter[str] = Counter()
        for item in find_expressions(run):
            occurrence = seen[item.raw]
            seen[item.raw] += 1
            new = fix.replacements.get(item.start)
            if new is None:
                continue
            where = locate(plan.doc, start, item.raw, occurrence, run.count("\n") + 3)
            if where is None:
                raise ValueError(f"line {start}: could not find `{item.raw}` in the file")
            replacements.setdefault(where[0], []).append((where[1], item.raw, new))
        insertions.append(_env_insertion(fix, lines))
    for number, items in replacements.items():
        text = lines[number - 1]
        for column, old, new in sorted(items, reverse=True):
            index = column - 1
            if text[index:index + len(old)] != old:
                raise ValueError(f"line {number}: the file does not contain `{old}` where expected")
            text = text[:index] + new + text[index + len(old):]
        lines[number - 1] = text
    for before, new_lines in sorted(insertions, key=lambda t: t[0], reverse=True):
        if before > 0 and not lines[before - 1].endswith(("\n", "\r")):
            lines[before - 1] += eol
        lines[before:before] = [line + eol for line in new_lines]
    return "".join(lines)


def _env_insertion(fix: StepFix, lines: list[str]) -> tuple[int, list[str]]:
    if not fix.env:
        return len(lines), []
    node = fix.step.node
    env = node.get("env")
    entries = [f"{name}: {_yaml_value(raw)}" for name, raw in fix.env.items()]
    if env is not None:
        key_line = node.lc.key("env")[0]
        first = next(iter(env))
        column = env.lc.key(first)[1]
        return key_line + 1, [" " * column + entry for entry in entries]
    key_line, column = node.lc.line, node.lc.col
    end = key_line + 1
    while end < len(lines):
        stripped = lines[end].strip()
        indent = len(lines[end]) - len(lines[end].lstrip(" "))
        if stripped and indent < column:
            break
        end += 1
    while end > key_line + 1 and not lines[end - 1].strip():
        end -= 1
    return end, [" " * column + "env:", *(" " * (column + 2) + entry for entry in entries)]


# --- verification ----------------------------------------------------------------------------------------------


def _plain(node: Any) -> Any:
    if isinstance(node, dict):
        return {str(k): _plain(v) for k, v in node.items()}
    if isinstance(node, list):
        return [_plain(v) for v in node]
    return node if node is None or isinstance(node, (bool, int, float)) else str(node)


def _step_path(step: Step) -> list[Any]:
    if step.job.composite:
        return ["runs", "steps", step.index]
    return ["jobs", step.job.id, "steps", step.index]


def _check_structure(plan: FilePlan) -> str | None:
    """None if the new text parses to the original document with exactly the planned changes."""
    try:
        new = YAML(typ="rt").load(plan.new_text)
    except Exception as exc:  # ruamel raises many error types
        return f"the rewritten file is not valid YAML ({type(exc).__name__})"
    expected = copy.deepcopy(_plain(plan.doc.data))
    for fix in plan.steps:
        node = expected
        for key in _step_path(fix.step):
            node = node[str(key) if isinstance(node, dict) else key]
        node["run"] = fix.run
        if fix.env:
            node.setdefault("env", {}).update(fix.env)
    if _plain(new) != expected:
        return "the rewritten file does not parse to the intended workflow"
    return None


def _mirror(plans: list[FilePlan], documents: list[Document], base: Path, fixed: bool) -> dict[Path, str]:
    """Write the scanned files under `base`; returns mirrored path -> key."""
    roots = sorted({doc.root for doc in documents}, key=str)
    by_path = {plan.doc.path: plan for plan in plans}
    keys = {}
    for doc in documents:
        try:
            relative = doc.path.relative_to(doc.root)
        except ValueError:
            relative = Path(doc.path.name)
        target = base / f"r{roots.index(doc.root)}" / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        plan = by_path.get(doc.path)
        text = plan.new_text if fixed and plan is not None and plan.steps and not plan.problems else \
            read_source(doc.path)
        target.write_text(text, encoding="utf-8", newline="")
        keys[target.resolve()] = doc.display
    return keys


def _counts(result: ScanResult, keys: dict[Path, str], base: Path) -> Counter:
    counts: Counter = Counter()
    for finding in result.findings:
        path = (base / finding.location.path).resolve()
        counts[(keys.get(path, finding.location.path), finding.rule_id)] += 1
    return counts


def _verify(result: FixResult, documents: list[Document]) -> None:
    with tempfile.TemporaryDirectory(prefix="actaudit-fix-") as tmp:
        before_dir, after_dir = Path(tmp) / "before", Path(tmp) / "after"
        before_keys = _mirror(result.plans, documents, before_dir, fixed=False)
        after_keys = _mirror(result.plans, documents, after_dir, fixed=True)
        before = _counts(scan([before_dir], min_severity=Severity.INFO, display_base=before_dir), before_keys,
                         before_dir)
        after = _counts(scan([after_dir], min_severity=Severity.INFO, display_base=after_dir), after_keys,
                        after_dir)
    problems = [f"{path}: {after[(path, rule)] - count} new {rule} finding(s) after the fix"
                for (path, rule), count in after.items() if count > before.get((path, rule), 0)]
    for plan in result.changed:
        key = (plan.doc.display, "AA001")
        if after.get(key, 0) > before.get(key, 0) - plan.replaced:
            problems.append(f"{plan.doc.display}: the rescan still reports some of the injections that were fixed")
    if problems:
        result.errors += [f"verification failed, nothing written: {p}" for p in problems]
        return
    result.verified = True
    result.removed = sum(before.get((p.doc.display, "AA001"), 0) - after.get((p.doc.display, "AA001"), 0)
                         for p in result.changed)


# --- entry point -----------------------------------------------------------------------------------------------


def plan_fixes(targets: list[Path], *, verify: bool = True) -> FixResult:
    found = scan(targets, min_severity=Severity.INFO)
    wanted: dict[str, set[tuple[int, int]]] = {}
    for finding in found.findings:
        if finding.rule_id == "AA001":
            wanted.setdefault(finding.location.path, set()).add((finding.location.line, finding.location.column))
    plans = []
    for analysis in found.analyses:
        doc = analysis.doc
        if doc.display not in wanted:
            continue
        plan = FilePlan(doc, read_source(doc.path))
        for step in analysis.steps():
            _plan_step(analysis, step, wanted[doc.display], plan)
            if step.node.get("run") is None and step.uses_ref is not None and \
                    step.uses_ref.slug == "actions/github-script":
                for item in find_expressions(as_text(step.with_.get("script")) or ""):
                    where = locate(doc, step.position("with")[0], item.raw, 0, 200)
                    if where in wanted[doc.display]:
                        plan.reviews.append(Review(
                            doc.display, where[0], where[1], item.raw,
                            "github-script code: add it to the step's `env:` and read `process.env.NAME`, or use "
                            "`context.payload`"))
        if plan.steps:
            try:
                plan.new_text = _render(plan)
                problem = _check_structure(plan)
            except (ValueError, KeyError, AttributeError, IndexError, TypeError) as exc:
                problem = f"could not rewrite the file safely: {exc}"
            if problem:
                plan.problems.append(problem)
        plans.append(plan)
    result = FixResult(plans, list(found.errors))
    result.errors += [f"{p.doc.display}: {problem}; nothing will be written" for p in plans for problem in p.problems]
    if verify and result.changed:
        _verify(result, found.documents)
    return result


def write_fixes(result: FixResult) -> list[Path]:
    written = []
    for plan in result.changed:
        raw = plan.doc.path.read_bytes()
        bom = raw.startswith(b"\xef\xbb\xbf")
        plan.doc.path.write_bytes((b"\xef\xbb\xbf" if bom else b"") + plan.new_text.encode("utf-8"))
        written.append(plan.doc.path)
    return written
