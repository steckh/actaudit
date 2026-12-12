"""Where each `${{ }}` sits in a JavaScript snippet (actions/github-script): code, a string, or a comment.

It matters because a JSON-encoded value (`${{ toJSON(x) }}`, or an action output already encoded as JSON) is
inert where JavaScript expects an expression: JSON is valid JavaScript, its strings escape every quote and
backslash, and there is no way out of them. The same value inside a string literal is dangerous: its own quotes
end the string, and whatever follows runs as code.
"""

from __future__ import annotations

from .expressions import Embedded

CODE, STRING, TEMPLATE, COMMENT = "code", "string", "template literal", "comment"


def _mask(script: str, spans: list[Embedded]) -> str:
    chars = list(script)
    for embedded in spans:
        chars[embedded.start:embedded.end] = "0" * (embedded.end - embedded.start)  # a number: neutral as code
    return "".join(chars)


def js_contexts(script: str, spans: list[Embedded]) -> list[str]:
    """The context of each span, by its start. Regular expression literals are treated as code (conservative:
    an expression inside one is reported)."""
    text = _mask(script, spans)
    starts = {e.start: n for n, e in enumerate(spans)}
    result = [CODE] * len(spans)
    # The stack holds what we are inside: "code" (top level or `${ }` in a template), "'", '"', "`".
    stack: list[str] = ["code"]
    braces: list[int] = [0]  # open `{` count per code frame, to find the `}` that closes `${`
    i, n = 0, len(text)
    while i < n:
        if i in starts:
            top = stack[-1]
            result[starts[i]] = {"'": STRING, '"': STRING, "`": TEMPLATE}.get(top, CODE)
        c = text[i]
        top = stack[-1]
        if top == "code":
            if c == "/" and text.startswith("//", i):
                end = text.find("\n", i)
                end = n if end < 0 else end
                for start, k in starts.items():
                    if i <= start < end:
                        result[k] = COMMENT
                i = end
                continue
            if c == "/" and text.startswith("/*", i):
                end = text.find("*/", i + 2)
                end = n if end < 0 else end + 2
                for start, k in starts.items():
                    if i <= start < end:
                        result[k] = COMMENT
                i = end
                continue
            if c in "'\"`":
                stack.append(c)
            elif c == "{":
                braces[-1] += 1
            elif c == "}":
                if braces[-1] == 0 and len(stack) > 1:  # end of a `${ }` inside a template literal
                    stack.pop()
                    braces.pop()
                else:
                    braces[-1] = max(0, braces[-1] - 1)
        elif top in "'\"":
            if c == "\\":
                i += 2
                continue
            if c == top or c == "\n":  # a newline ends a broken string; recover as code
                stack.pop()
        elif top == "`":
            if c == "\\":
                i += 2
                continue
            if c == "`":
                stack.pop()
            elif c == "$" and text.startswith("${", i):
                stack.append("code")
                braces.append(0)
                i += 2
                continue
        i += 1
    return result
