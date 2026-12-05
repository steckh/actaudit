from __future__ import annotations

import pytest

from actaudit.expressions import (
    Binary,
    Call,
    ExpressionError,
    Ident,
    Index,
    Literal,
    Not,
    Prop,
    expression_paths,
    expression_taint,
    find_expressions,
    parse,
)


def test_find_expressions_handles_braces_inside_strings():
    text = "a ${{ format('}}{0}', github.head_ref) }} b ${{ env.X }}"
    found = find_expressions(text)
    assert [e.inner for e in found] == ["format('}}{0}', github.head_ref)", "env.X"]
    assert text[found[0].start : found[0].end] == found[0].raw


def test_find_expressions_ignores_unterminated():
    assert find_expressions("echo ${{ github.head_ref") == []


def test_parse_precedence_and_shapes():
    node = parse("!a.b || c == 'x' && contains(d.*.e, 'y')")
    assert isinstance(node, Binary) and node.op == "||"
    assert isinstance(node.left, Not)
    assert isinstance(node.right, Binary) and node.right.op == "&&"
    assert isinstance(node.right.right, Call) and node.right.right.name == "contains"
    assert node.right.right.args[0] == Prop(Prop(Ident("d"), "*"), "e")


def test_parse_literals_and_indexing():
    assert parse("null") == Literal(None)
    assert parse("TRUE") == Literal(True)
    assert parse("0x1F") == Literal(31.0)
    assert parse("'it''s'") == Literal("it's")
    node = parse("github.event.commits[0].message")
    assert isinstance(node, Prop) and isinstance(node.obj, Index)


def test_function_names_are_case_insensitive():
    assert parse("toJson(github)") == Call("tojson", (Ident("github"),))


@pytest.mark.parametrize("bad", ["a ==", "(a", "a.", "'open", "a b", "@"])
def test_parse_errors(bad):
    with pytest.raises(ExpressionError):
        parse(bad)


def test_referenced_paths_normalize_indexes_and_case():
    paths = expression_paths("contains(GitHub.Event.Commits[0].Message, steps['my-step'].outputs[matrix.k])")
    assert ("github", "event", "commits", "*", "message") in paths
    assert ("steps", "my-step", "outputs", "*") in paths
    assert ("matrix", "k") in paths


def _resolve(path):
    return frozenset({".".join(path)}) if path[0] == "bad" else frozenset()


@pytest.mark.parametrize(
    ("expression", "tainted"),
    [
        ("bad.x", True),
        ("format('{0}', bad.x)", True),
        ("join(bad.list, ',')", True),
        ("toJSON(bad.obj)", True),
        ("fromJSON(bad.json).field", True),
        ("bad.x || 'default'", True),
        ("'fallback' || bad.x", True),
        ("bad.x && 'safe'", False),  # yields 'safe' or a falsy bad.x, which is empty
        ("ok.x && bad.x", True),
        ("bad.x == 'y'", False),
        ("!bad.x", False),
        ("contains(bad.x, 'y')", False),
        ("startsWith(bad.x, 'y')", False),
        ("hashFiles(bad.x)", False),
        ("'literal'", False),
        ("ok.x", False),
    ],
)
def test_taint_semantics(expression, tainted):
    assert bool(expression_taint(expression, _resolve)) is tainted


def test_unparsable_expression_falls_back_to_regex():
    # `@` makes this invalid, but the context reference is still found
    assert expression_taint("github.head_ref @ x", lambda p: frozenset({p})) == {("github", "head_ref")}
