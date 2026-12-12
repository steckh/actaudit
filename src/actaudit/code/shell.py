"""Shell scripts: downloads run without verification, `eval` and `sh -c` on variable text, TLS checks turned off."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from ..rules.remote_script import remote_executions

_SINGLE_QUOTED = re.compile(r"'[^'\n]*'")
_HEREDOC = re.compile(r"<<-?\s*(['\"]?)(\w+)\1")
# eval / sh -c / bash -c with an expansion in the command text
_EVAL = re.compile(r"(?:^|[;&|({`]|\bthen\s|\bdo\s|\belse\s|\$\()\s*(?:command\s+|builtin\s+)?eval\s+(?P<rest>.+)")
_SH_C = re.compile(r"(?:^|[;&|({`]|\bthen\s|\bdo\s|\$\(|\bsudo\s+|\bexec\s+|\bxargs\s+(?:-\S+\s+)*)"
                   r"\s*(?:/usr)?(?:/bin/)?(?:ba|z|da|k)?sh\s+(?:-[a-z]+\s+)*-[a-z]*c\s+(?P<rest>.+)")
_EXPANSION = re.compile(r"\$(?:\{(?P<braced>[^}]+)\}|(?P<name>[A-Za-z_]\w*|[0-9@*]))")
_INSECURE = (
    (re.compile(r"(?:^|[\s;&|(])(?:curl|wget2?)\b[^\n;&|]*\s(?:-k|--insecure)\b"), "curl -k / --insecure"),
    (re.compile(r"\bcurl\b[^\n;&|]*\s-[a-zA-Z]*k[a-zA-Z]*\s"), "curl -k / --insecure"),
    (re.compile(r"\bwget\b[^\n;&|]*--no-check-certificate"), "wget --no-check-certificate"),
    (re.compile(r"\bgit\b[^\n;&|]*http\.sslVerify[= ](?:false|0)", re.IGNORECASE), "git http.sslVerify=false"),
    (re.compile(r"\bGIT_SSL_NO_VERIFY=(?:1|true)", re.IGNORECASE), "GIT_SSL_NO_VERIFY"),
    (re.compile(r"\b(?:pip3?|python3? -m pip)\s+install\b[^\n;&|]*--trusted-host"), "pip --trusted-host"),
    (re.compile(r"\bnpm\s+config\s+set\s+strict-ssl\s+false"), "npm strict-ssl false"),
    (re.compile(r"\bNODE_TLS_REJECT_UNAUTHORIZED=['\"]?0"), "NODE_TLS_REJECT_UNAUTHORIZED=0"),
)


@dataclass(frozen=True)
class ShellHit:
    rule: str
    line: int
    column: int
    command: str
    detail: str  # the scheme for downloads, the variables for eval, the option for TLS
    variables: tuple[str, ...] = ()
    in_function: bool = False  # inside a shell function, where $1 is the function's argument, not the script's


def logical_lines(text: str) -> Iterator[tuple[int, str]]:
    """(1-based line, code) with comments, single-quoted text and heredoc bodies blanked, continuations joined."""
    lines = text.splitlines()
    heredoc: str | None = None
    pending: tuple[int, str] | None = None
    for number, raw in enumerate(lines, 1):
        if heredoc is not None:
            if raw.strip() == heredoc:
                heredoc = None
            continue
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        code = _SINGLE_QUOTED.sub(lambda m: "'" + " " * (len(m.group(0)) - 2) + "'", raw)
        code = re.sub(r"(^|\s)#.*$", r"\1", code)
        match = _HEREDOC.search(code)
        if match:
            heredoc = match.group(2)
        if pending is not None:
            code = pending[1] + " " + code.strip()
            number = pending[0]
        if code.rstrip().endswith("\\"):
            pending = (number, code.rstrip()[:-1])
            continue
        pending = None
        yield number, code


def variables_in(text: str) -> tuple[str, ...]:
    found = []
    for match in _EXPANSION.finditer(text):
        name = match.group("name") or (match.group("braced") or "").lstrip("#!").split(":")[0].split("[")[0]
        name = re.split(r"[^\w@*]", name)[0] if name else ""
        if name:
            found.append(name)
    return tuple(dict.fromkeys(found))


_FUNCTION = re.compile(r"^\s*(?:function\s+[\w:.-]+\s*(?:\(\s*\))?|[\w:.-]+\s*\(\s*\))\s*\{?")
_OPEN = re.compile(r"(?:^|[\s;])\{(?=\s|$)")
_CLOSE = re.compile(r"(?:^|[\s;])\}(?=[\s;)]|$)")


def analyze(text: str) -> list[ShellHit]:
    hits: list[ShellHit] = []
    depth = 0  # braces open since the outermost function started; 0 outside functions
    awaiting = False  # saw `name()` and wait for its `{`
    for index, command, scheme in remote_executions(text):
        line = index + 1
        column = len(text.splitlines()[index]) - len(text.splitlines()[index].lstrip()) + 1
        hits.append(ShellHit("AA120", line, column, command, scheme or ""))
    for number, code in logical_lines(text):
        quoted = re.sub(r'"(?:[^"\\]|\\.)*"', '""', code)  # braces inside double quotes are text
        opens, closes = len(_OPEN.findall(quoted)), len(_CLOSE.findall(quoted))
        starts = bool(_FUNCTION.match(quoted)) and not depth
        inside = depth > 0 or starts or awaiting
        for pattern in (_EVAL, _SH_C):
            match = pattern.search(code)
            if match:
                rest = match.group("rest")
                found = variables_in(rest)
                if found:
                    hits.append(ShellHit("AA121", number, match.start() + 1, code.strip(),
                                         "eval" if pattern is _EVAL else "sh -c", found, inside))
                break
        if starts or awaiting or depth:
            if (starts or awaiting) and not depth and not opens:
                awaiting = True  # `name()` with `{` on the next line
            else:
                awaiting = False
                depth = max(0, depth + opens - closes)
        for pattern, option in _INSECURE:
            if pattern.search(code):
                hits.append(ShellHit("AA122", number, 1, code.strip(), option))
                break
    return hits
