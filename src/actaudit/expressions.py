"""A parser for GitHub Actions expressions and a taint evaluator over the resulting syntax tree.

Expressions look like `${{ github.event.issue.title }}` or `contains(github.event.pull_request.labels.*.name, 'ok')`.
Parsing them (instead of grepping) lets the analyzer tell that `contains(...)`, `==` and `!` produce booleans
and therefore can't carry attacker-controlled text, while `format(...)`, `join(...)` and `toJSON(...)` can.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from functools import lru_cache
from typing import TypeVar

T = TypeVar("T")


class ExpressionError(ValueError):
    pass


# --- finding `${{ ... }}` in text --------------------------------------------


@dataclass(frozen=True)
class Embedded:
    raw: str  # the full `${{ ... }}` text
    inner: str  # what's between the braces, stripped
    start: int
    end: int


def find_expressions(text: str) -> list[Embedded]:
    """Every `${{ ... }}` in `text`, honouring `}}` that appears inside quoted strings."""
    if "${{" not in text:
        return []
    return list(_find_expressions(text))


@lru_cache(maxsize=8192)
def _find_expressions(text: str) -> tuple[Embedded, ...]:
    return tuple(_scan_expressions(text))


def _scan_expressions(text: str) -> list[Embedded]:
    found: list[Embedded] = []
    position = 0
    while True:
        start = text.find("${{", position)
        if start < 0:
            return found
        cursor = start + 3
        in_string = False
        while cursor < len(text):
            char = text[cursor]
            if in_string:
                if char == "'":
                    if text.startswith("''", cursor):
                        cursor += 2
                        continue
                    in_string = False
            elif char == "'":
                in_string = True
            elif text.startswith("}}", cursor):
                break
            cursor += 1
        else:
            return found  # unterminated
        end = cursor + 2
        found.append(Embedded(text[start:end], text[start + 3 : cursor].strip(), start, end))
        position = end


# --- tokens --------------------------------------------------------------------


@dataclass(frozen=True)
class Token:
    kind: str  # "num", "str", "ident", "op" or "eof"
    value: str | None
    pos: int


_OPERATORS = ("==", "!=", "<=", ">=", "&&", "||", "<", ">", "!", "(", ")", "[", "]", ".", ",", "*")
_NUMBER = re.compile(r"0x[0-9a-fA-F]+|[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?")
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")
_PROPERTY = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]*")


def tokenize(text: str) -> list[Token]:
    tokens: list[Token] = []
    i, n = 0, len(text)
    while i < n:
        char = text[i]
        if char.isspace():
            i += 1
            continue
        if char == "'":
            j, chars = i + 1, []
            while True:
                if j >= n:
                    raise ExpressionError(f"unterminated string starting at offset {i}")
                if text[j] == "'":
                    if j + 1 < n and text[j + 1] == "'":
                        chars.append("'")
                        j += 2
                        continue
                    break
                chars.append(text[j])
                j += 1
            tokens.append(Token("str", "".join(chars), i))
            i = j + 1
            continue
        if tokens and tokens[-1].kind == "op" and tokens[-1].value == ".":
            # property names may start with a digit (`commits.0.message`), or be `*`
            if char == "*":
                tokens.append(Token("op", "*", i))
                i += 1
                continue
            match = _PROPERTY.match(text, i)
            if not match:
                raise ExpressionError(f"expected a property name at offset {i}")
            tokens.append(Token("ident", match.group(), i))
            i = match.end()
            continue
        if char.isdigit() or char in "+-.":
            match = _NUMBER.match(text, i)
            if match:
                tokens.append(Token("num", match.group(), i))
                i = match.end()
                continue
        match = _IDENT.match(text, i)
        if match:
            tokens.append(Token("ident", match.group(), i))
            i = match.end()
            continue
        for op in _OPERATORS:
            if text.startswith(op, i):
                tokens.append(Token("op", op, i))
                i += len(op)
                break
        else:
            raise ExpressionError(f"unexpected character {char!r} at offset {i}")
    tokens.append(Token("eof", None, n))
    return tokens


# --- syntax tree ---------------------------------------------------------------


@dataclass(frozen=True)
class Literal:
    value: object


@dataclass(frozen=True)
class Ident:
    name: str


@dataclass(frozen=True)
class Prop:
    obj: Node
    name: str  # "*" for the `.*` filter


@dataclass(frozen=True)
class Index:
    obj: Node
    index: Node


@dataclass(frozen=True)
class Call:
    name: str  # lower-cased; function names are case-insensitive
    args: tuple[Node, ...]


@dataclass(frozen=True)
class Not:
    operand: Node


@dataclass(frozen=True)
class Binary:
    op: str
    left: Node
    right: Node


Node = Literal | Ident | Prop | Index | Call | Not | Binary


class _Parser:
    def __init__(self, tokens: list[Token]):
        self.tokens = tokens
        self.i = 0

    def peek(self) -> Token:
        return self.tokens[self.i]

    def advance(self) -> Token:
        token = self.tokens[self.i]
        self.i += 1
        return token

    def accept(self, op: str) -> bool:
        token = self.peek()
        if token.kind == "op" and token.value == op:
            self.i += 1
            return True
        return False

    def expect(self, op: str) -> None:
        if not self.accept(op):
            token = self.peek()
            raise ExpressionError(f"expected {op!r} at offset {token.pos}")

    def parse(self) -> Node:
        node = self.parse_or()
        if self.peek().kind != "eof":
            raise ExpressionError(f"unexpected input at offset {self.peek().pos}")
        return node

    def parse_or(self) -> Node:
        node = self.parse_and()
        while self.accept("||"):
            node = Binary("||", node, self.parse_and())
        return node

    def parse_and(self) -> Node:
        node = self.parse_equality()
        while self.accept("&&"):
            node = Binary("&&", node, self.parse_equality())
        return node

    def parse_equality(self) -> Node:
        node = self.parse_comparison()
        while self.peek().kind == "op" and self.peek().value in ("==", "!="):
            op = self.advance().value
            node = Binary(op, node, self.parse_comparison())
        return node

    def parse_comparison(self) -> Node:
        node = self.parse_unary()
        while self.peek().kind == "op" and self.peek().value in ("<", "<=", ">", ">="):
            op = self.advance().value
            node = Binary(op, node, self.parse_unary())
        return node

    def parse_unary(self) -> Node:
        if self.accept("!"):
            return Not(self.parse_unary())
        return self.parse_postfix()

    def parse_postfix(self) -> Node:
        node = self.parse_primary()
        while True:
            if self.accept("."):
                token = self.advance()
                if token.kind == "op" and token.value == "*":
                    node = Prop(node, "*")
                elif token.kind == "ident":
                    node = Prop(node, token.value)
                else:
                    raise ExpressionError(f"expected a property name at offset {token.pos}")
            elif self.accept("["):
                index = self.parse_or()
                self.expect("]")
                node = Index(node, index)
            else:
                return node

    def parse_primary(self) -> Node:
        token = self.advance()
        if token.kind == "num":
            return Literal(_number(token.value))
        if token.kind == "str":
            return Literal(token.value)
        if token.kind == "ident":
            lowered = token.value.lower()
            if lowered in ("true", "false"):
                return Literal(lowered == "true")
            if lowered == "null":
                return Literal(None)
            if self.accept("("):
                args: list[Node] = []
                if not self.accept(")"):
                    while True:
                        args.append(self.parse_or())
                        if self.accept(")"):
                            break
                        self.expect(",")
                return Call(lowered, tuple(args))
            return Ident(lowered)
        if token.kind == "op" and token.value == "(":
            node = self.parse_or()
            self.expect(")")
            return node
        raise ExpressionError(f"unexpected token at offset {token.pos}")


def _number(text: str) -> float:
    return float(int(text, 16)) if text.lower().startswith("0x") else float(text)


@lru_cache(maxsize=4096)
def parse(text: str) -> Node:
    return _Parser(tokenize(text)).parse()


# --- context references --------------------------------------------------------


def context_path(node: Node) -> tuple[str, ...] | None:
    """`github.event.commits[0].message` -> ("github", "event", "commits", "*", "message")."""
    if isinstance(node, Ident):
        return (node.name.lower(),)
    if isinstance(node, Prop):
        base = context_path(node.obj)
        return None if base is None else (*base, node.name.lower())
    if isinstance(node, Index):
        base = context_path(node.obj)
        if base is None:
            return None
        index = node.index
        segment = index.value.lower() if isinstance(index, Literal) and isinstance(index.value, str) else "*"
        return (*base, segment)
    return None


def _chain_indexes(node: Node) -> Iterator[Node]:
    while isinstance(node, (Prop, Index)):
        if isinstance(node, Index):
            yield node.index
        node = node.obj


def referenced_paths(node: Node) -> Iterator[tuple[str, ...]]:
    """Every maximal context path the expression reads, including ones only used in conditions."""
    if isinstance(node, (Ident, Prop, Index)):
        path = context_path(node)
        if path is not None:
            yield path
            for index in _chain_indexes(node):
                yield from referenced_paths(index)
            return
        yield from referenced_paths(node.obj)
        if isinstance(node, Index):
            yield from referenced_paths(node.index)
    elif isinstance(node, Call):
        for arg in node.args:
            yield from referenced_paths(arg)
    elif isinstance(node, Not):
        yield from referenced_paths(node.operand)
    elif isinstance(node, Binary):
        yield from referenced_paths(node.left)
        yield from referenced_paths(node.right)


def walk(node: Node) -> Iterator[Node]:
    yield node
    if isinstance(node, (Prop, Index)):
        yield from walk(node.obj)
        if isinstance(node, Index):
            yield from walk(node.index)
    elif isinstance(node, Call):
        for arg in node.args:
            yield from walk(arg)
    elif isinstance(node, Not):
        yield from walk(node.operand)
    elif isinstance(node, Binary):
        yield from walk(node.left)
        yield from walk(node.right)


# --- taint ---------------------------------------------------------------------

# Functions whose result can't contain attacker text, whatever their arguments are.
_SAFE_FUNCTIONS = frozenset({
    "contains", "startswith", "endswith", "success", "always", "failure", "cancelled", "hashfiles",
})
_COMPARISONS = frozenset({"==", "!=", "<", "<=", ">", ">="})


def taint(node: Node, resolve: Callable[[tuple[str, ...]], frozenset[T]]) -> frozenset[T]:
    """Which tainted values can end up in the *result* of `node`."""
    if isinstance(node, Literal):
        return frozenset()
    if isinstance(node, (Ident, Prop, Index)):
        path = context_path(node)
        if path is not None:
            return resolve(path)
        return taint(node.obj, resolve)  # property of a computed value, e.g. fromJSON(x).y
    if isinstance(node, Call):
        if node.name in _SAFE_FUNCTIONS:
            return frozenset()
        return frozenset().union(*(taint(arg, resolve) for arg in node.args))
    if isinstance(node, Not):
        return frozenset()
    if isinstance(node, Binary):
        if node.op in _COMPARISONS:
            return frozenset()
        if node.op == "&&":
            # `a && b` yields b when a is truthy and a falsy a otherwise ('' / 0 / null / false): harmless
            return taint(node.right, resolve)
        return taint(node.left, resolve) | taint(node.right, resolve)
    return frozenset()


# Used when an expression doesn't parse: GitHub would reject it, but we'd rather over-report than miss.
_FALLBACK = re.compile(
    r"(?<![\w.])(github|env|steps|needs|inputs|matrix|vars|secrets|job|runner|strategy)"
    r"((?:\.(?:[A-Za-z0-9_-]+|\*)|\[[^\]]*\])*)",
    re.IGNORECASE,
)
_FALLBACK_PART = re.compile(r"\.([A-Za-z0-9_-]+|\*)|\[\s*'([^']*)'\s*\]|\[[^\]]*\]")


def _fallback_paths(text: str) -> Iterator[tuple[str, ...]]:
    for match in _FALLBACK.finditer(text):
        segments = [match.group(1).lower()]
        for part in _FALLBACK_PART.finditer(match.group(2)):
            if part.group(1):
                segments.append(part.group(1).lower())
            elif part.group(2) is not None:
                segments.append(part.group(2).lower())
            else:
                segments.append("*")
        yield tuple(segments)


def expression_paths(inner: str) -> list[tuple[str, ...]]:
    try:
        return list(referenced_paths(parse(inner)))
    except (ExpressionError, RecursionError):
        return list(_fallback_paths(inner))


def expression_taint(inner: str, resolve: Callable[[tuple[str, ...]], frozenset[T]]) -> frozenset[T]:
    try:
        return taint(parse(inner), resolve)
    except (ExpressionError, RecursionError):
        return frozenset().union(*(resolve(path) for path in _fallback_paths(inner)))


def try_parse(inner: str) -> Node | None:
    try:
        return parse(inner)
    except (ExpressionError, RecursionError):
        return None
