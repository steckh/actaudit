"""YAML loading that keeps line/column information, plus helpers to map findings back to source text."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.comments import CommentedMap
from ruamel.yaml.error import MarkedYAMLError, YAMLError

ACTION_FILENAMES = ("action.yml", "action.yaml")


class LoadError(Exception):
    """A file could not be read or parsed."""


@dataclass(eq=False)
class Document:
    path: Path
    display: str
    kind: str  # "workflow" or "action"
    data: CommentedMap
    lines: list[str] = field(repr=False)
    root: Path = field(default_factory=Path)  # repository root, used to resolve `uses: ./...`
    repository: str | None = None  # "owner/repo" when known, from the git remote or --repo
    remote: bool = False  # fetched from a third-party repository by --resolve-remote; analyzed, not reported

    _credentials: frozenset[str] | None = field(default=None, init=False, repr=False)

    def line(self, number: int) -> str:
        if 1 <= number <= len(self.lines):
            return self.lines[number - 1]
        return ""

    def quote(self, number: int) -> str:
        """A source line for showing in output: like `line`, but with hardcoded credentials masked."""
        return self.mask(self.line(number))

    def mask(self, text: str) -> str:
        """`text` (taken from this file) with the file's hardcoded credentials masked, for output."""
        from .credentials import find_credentials, mask  # credentials builds on this module

        if self._credentials is None:
            self._credentials = frozenset(s for c in find_credentials(self.data) for s in c.hidden)
        return mask(text, self._credentials)


def _parser() -> YAML:
    yaml = YAML(typ="rt")  # round-trip mode keeps positions; YAML 1.2 keeps `on:` a string key
    yaml.allow_duplicate_keys = True
    return yaml


def load_yaml(path: Path) -> tuple[Any, list[str]]:
    try:
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise LoadError(f"cannot read file: {exc}") from exc
    try:
        data = _parser().load(text)
    except YAMLError as exc:
        raise LoadError(_describe_yaml_error(exc)) from exc
    except (ValueError, TypeError, RecursionError) as exc:  # malformed input that slips past the parser
        raise LoadError(f"invalid YAML: {exc}") from exc
    return data, text.splitlines()


def _describe_yaml_error(exc: YAMLError) -> str:
    if isinstance(exc, MarkedYAMLError) and exc.problem_mark is not None:
        mark = exc.problem_mark
        problem = exc.problem or "invalid YAML"
        return f"invalid YAML at line {mark.line + 1}, column {mark.column + 1}: {problem}"
    first = str(exc).strip().splitlines()
    return f"invalid YAML: {first[0] if first else type(exc).__name__}"


def classify(path: Path, data: Any) -> str | None:
    """Return "workflow", "action" or None for YAML that is neither."""
    if not isinstance(data, dict):
        return None
    if path.name.lower() in ACTION_FILENAMES and isinstance(data.get("runs"), dict):
        return "action"
    if "jobs" in data and "on" in data:
        return "workflow"
    return None


# --- positions (all 1-based) -------------------------------------------------


def node_position(node: Any) -> tuple[int, int]:
    lc = getattr(node, "lc", None)
    if lc is None or lc.line is None:
        return 1, 1
    return lc.line + 1, lc.col + 1


def key_position(mapping: Any, key: Any) -> tuple[int, int]:
    try:
        line, col = mapping.lc.key(key)
    except (AttributeError, KeyError, TypeError):
        return node_position(mapping)
    return line + 1, col + 1


def value_position(mapping: Any, key: Any) -> tuple[int, int]:
    try:
        line, col = mapping.lc.value(key)
    except (AttributeError, KeyError, TypeError):
        return key_position(mapping, key)
    return line + 1, col + 1


def item_position(seq: Any, index: int) -> tuple[int, int]:
    try:
        line, col = seq.lc.item(index)
    except (AttributeError, KeyError, TypeError, IndexError):
        return node_position(seq)
    return line + 1, col + 1


def scalar_position(parent: Any, key: Any) -> tuple[int, int]:
    if isinstance(parent, list):
        return item_position(parent, key)
    return value_position(parent, key)


def locate(doc: Document, start_line: int, needle: str, occurrence: int = 0,
           span: int | None = None) -> tuple[int, int] | None:
    """Find the `occurrence`-th appearance of `needle` at or after `start_line`."""
    if not needle:
        return None
    last = len(doc.lines) if span is None else min(len(doc.lines), start_line + span)
    seen = 0
    for number in range(max(start_line, 1), last + 1):
        text = doc.lines[number - 1]
        index = text.find(needle)
        while index >= 0:
            if seen == occurrence:
                return number, index + 1
            seen += 1
            index = text.find(needle, index + 1)
    return None


def locate_in(doc: Document, parent: Any, key: Any, needle: str, occurrence: int = 0) -> tuple[int, int]:
    """Position of `needle` inside the scalar `parent[key]`, falling back to the scalar's start."""
    start = scalar_position(parent, key)
    value = parent[key]
    span = (value.count("\n") + 3) if isinstance(value, str) else 3
    return locate(doc, start[0], needle, occurrence, span) or start


def walk_strings(node: Any, path: tuple = ()) -> Iterator[tuple[Any, Any, str, tuple]]:
    """Yield (parent, key, value, path) for every string scalar below `node`."""
    if isinstance(node, dict):
        items = node.items()
    elif isinstance(node, list):
        items = enumerate(node)
    else:
        return
    for key, value in items:
        here = (*path, key)
        if isinstance(value, str):
            yield node, key, value, here
        elif isinstance(value, (dict, list)):
            yield from walk_strings(value, here)
