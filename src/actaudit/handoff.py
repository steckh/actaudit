"""From workflows into the scripts they run.

A step like `run: python scripts/label.py` with `env: TITLE: ${{ github.event.issue.title }}` hands an
outsider's text to a script in the repository. The workflow rules stop at the `run:` line; this module works
out, for each script a workflow runs, which environment variables and arguments carry such text, so the code
rules can follow it inside the script (`os.environ["TITLE"]`, `"$TITLE"`, `sys.argv[1]`, `"$1"`).
"""

from __future__ import annotations

import re
from pathlib import Path

from .code.rules import Context
from .models import Severity
from .rules.base import Rule
from .workflow import as_map, as_text

# python script.py / python3 -u script.py / bash script.sh / sh ./x / ./script.sh / source x.sh
_INVOCATION = re.compile(
    r"(?:^|[;&|(]|\bthen\s|\bdo\s|\bexec\s|\btime\s)\s*(?:(?:sudo|env)\s+(?:-\S+\s+)*(?:\w+=\S*\s+)*)?(?:"
    r"(?:python[\d.]*|py|uv\s+run|poetry\s+run\s+python|pipenv\s+run\s+python)\s+(?:-[uOBIE]+\s+)*"
    r"(?P<py>[\w./${}-]+\.py)"
    r"|(?:ba|z|da|k)?sh\s+(?:-[a-z]+\s+)*(?P<sh>[\w./${}-]+)"
    r"|(?:source|\.)\s+(?P<sourced>[\w./${}-]+\.(?:ba)?sh)"
    r"|(?P<direct>(?:\$\{?GITHUB_WORKSPACE\}?|\$\{\{\s*github\.workspace\s*\}\})?\.{0,2}/[\w./-]+\.(?:sh|bash|py)"
    r"|[\w-]+/[\w./-]+\.(?:sh|bash|py))"
    r")(?P<args>[^;&|\n]*)",
    re.MULTILINE,
)
_WORKSPACE = re.compile(r"^(?:\$\{?GITHUB_WORKSPACE\}?|\$\{\{\s*github\.workspace\s*\}\})/")


def _invocations(run: str) -> list[tuple[str, str, str]]:
    """(script path, language, argument text) for each script the shell text runs."""
    out = []
    for match in _INVOCATION.finditer(run):
        if match.group("py"):
            path, language = match.group("py"), "python"
        elif match.group("sh"):
            path, language = match.group("sh"), "shell"
            if "/" not in path and not path.endswith((".sh", ".bash")):
                continue  # `bash -c ...`, `sh something`: a command, not a file
        elif match.group("sourced"):
            path, language = match.group("sourced"), "shell"
        else:
            path = match.group("direct")
            language = "python" if path.endswith(".py") else "shell"
        out.append((_WORKSPACE.sub("", path), language, match.group("args") or ""))
    return out


def script_contexts(analyses: list) -> dict[Path, Context]:
    """For every script in the repository that a workflow step runs: the inputs an outsider controls."""
    contexts: dict[Path, Context] = {}
    for analysis in analyses:
        doc = analysis.doc
        if doc.remote:
            continue
        for step in analysis.steps():
            run = step.run
            if not run:
                continue
            invocations = _invocations(run)
            if not invocations:
                continue
            scope = analysis.scope(step)
            line = step.position("run")[0]
            tainted: dict[str, str] = {}
            for name, taints in scope.env.items():
                if "*" in name or not taints:
                    continue
                exposures = [e for e in Rule.exposures(taints, analysis, step.job, step)
                             if e.severity >= Severity.HIGH]
                if exposures:
                    tainted[name.lower()] = f"the {exposures[0].taint.description} that {doc.display} passes in " \
                                            f"`{name.upper()}`"
            workdir = (as_text(step.node.get("working-directory"))
                       or as_text(as_map(as_map(step.job.node.get("defaults")).get("run")).get("working-directory"))
                       or "").strip()
            for path, _language, arguments in invocations:
                file = _locate(doc.root, workdir, path)
                if file is None:
                    continue
                argument_taints = scope.text(arguments) | scope.shell_vars(arguments)
                argv = None
                if argument_taints:
                    exposures = [e for e in Rule.exposures(argument_taints, analysis, step.job, step)
                                 if e.severity >= Severity.HIGH]
                    if exposures:
                        argv = f"the {exposures[0].taint.description} that {doc.display} passes as an argument"
                if not tainted and argv is None:
                    continue
                context = contexts.setdefault(file, Context())
                for name, label in tainted.items():
                    context.env_sources.setdefault(name, label)
                context.argv_source = context.argv_source or argv
                context.called_from.append(f"{doc.display}:{line}")
    return contexts


def _locate(root: Path, workdir: str, path: str) -> Path | None:
    if "$" in path or "{" in path:
        return None
    bases = [root / workdir] if workdir and "$" not in workdir else []
    for base in [*bases, root]:
        candidate = (base / path).resolve()
        try:
            candidate.relative_to(root.resolve())
        except ValueError:
            continue
        if candidate.is_file():
            return candidate
    return None
