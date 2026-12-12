"""Per-repository settings: `.github/actaudit.yml` (or `.actaudit.yml`) at the root of the scanned repository.

```yaml
min-severity: low          # hide findings below this
fail-on: high              # exit 1 at or above this, or `none`
exclude:                   # files to skip (globs, relative to the repository root)
  - "tests/fixtures/*"
trust-owners: [my-org]     # treat these owners' actions like GitHub's own when checking pins
score-weights: {critical: 30, high: 10}   # points each finding costs in the score
ignore:
  - AA005                  # a rule everywhere (id or name)
  - rule: untrusted-checkout
    paths: [".github/workflows/benchmark.yml"]
    reason: only runs after a maintainer approves it
```

Command-line options win over the file; lists (`ignore`, `exclude`, `trust-owners`) are combined.
"""

from __future__ import annotations

import contextlib
from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from .models import Severity
from .rules import find_rule
from .score import parse_weights

CONFIG_FILES = (".github/actaudit.yml", ".github/actaudit.yaml", ".actaudit.yml", ".actaudit.yaml")
_KEYS = {"min-severity", "fail-on", "exclude", "trust-owners", "ignore", "score-weights", "scope"}
_IGNORE_KEYS = {"rule", "paths", "reason"}


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Suppression:
    """Findings of `rule` in files matching one of `paths` (relative to `root`; empty = everywhere)."""
    rule: str
    paths: tuple[str, ...]
    root: Path
    reason: str = ""

    def matches(self, rule_id: str, path: Path | None, display: str) -> bool:
        if rule_id != self.rule:
            return False
        if not self.paths:
            return True
        candidates = [display]
        if path is not None:
            with contextlib.suppress(ValueError):
                candidates.append(path.resolve().relative_to(self.root).as_posix())
        return any(fnmatch(c, pattern) for c in candidates for pattern in self.paths)


@dataclass
class Config:
    path: Path | None = None
    min_severity: Severity | None = None
    fail_on: Severity | None = None
    fail_on_set: bool = False  # `fail-on: none` is a setting too
    excludes: list[str] = field(default_factory=list)  # as display globs
    trusted_owners: list[str] = field(default_factory=list)
    ignored_rules: set[str] = field(default_factory=set)  # everywhere
    suppressions: list[Suppression] = field(default_factory=list)  # only in some files
    score_weights: dict[Severity, float] | None = None
    scope: str | None = None  # all, workflows or code


def find_config(starts: list[Path]) -> Path | None:
    """The first config file in the repository roots of `starts` (the scan targets)."""
    from .scanner import find_repo_root

    seen = set()
    for start in starts:
        start = start.resolve()
        root = find_repo_root(start if start.is_dir() else start.parent)
        if root in seen:
            continue
        seen.add(root)
        for name in CONFIG_FILES:
            candidate = root / name
            if candidate.is_file():
                return candidate
    return None


def _strings(value: Any, key: str) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return list(value)
    raise ConfigError(f"`{key}` must be a string or a list of strings")


def _severity(value: Any, key: str) -> Severity:
    try:
        return Severity.parse(str(value))
    except ValueError:
        raise ConfigError(f"`{key}`: {value!r} is not a severity (info, low, medium, high, critical)") from None


def _rule_id(name: Any) -> str:
    rule = find_rule(str(name)) if isinstance(name, str) else None
    if rule is None:
        raise ConfigError(f"unknown rule {name!r} in `ignore`; see `actaudit rules`")
    return rule.info.id


def _display_glob(pattern: str, root: Path) -> str:
    """A repository-relative glob as a pattern for display paths (relative to the current directory)."""
    try:
        prefix = root.relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return pattern
    return pattern if prefix in ("", ".") else f"{prefix}/{pattern}"


def load_config(path: Path) -> Config:
    try:
        data = YAML(typ="safe").load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, YAMLError) as exc:
        raise ConfigError(f"can't read {path}: {exc}") from None
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: expected a mapping of settings")
    unknown = set(map(str, data)) - _KEYS
    if unknown:
        raise ConfigError(f"{path}: unknown setting(s) {', '.join(sorted(unknown))}; "
                          f"expected {', '.join(sorted(_KEYS))}")
    root = path.resolve().parent
    if root.name == ".github":
        root = root.parent
    config = Config(path=path)
    try:
        if "min-severity" in data:
            config.min_severity = _severity(data["min-severity"], "min-severity")
        if "fail-on" in data:
            value = data["fail-on"]
            config.fail_on_set = True
            config.fail_on = None if str(value).strip().lower() == "none" else _severity(value, "fail-on")
        if "scope" in data:
            scope = str(data["scope"]).strip().lower()
            if scope not in ("all", "workflows", "code"):
                raise ConfigError("`scope` must be all, workflows or code")
            config.scope = scope
        if "exclude" in data:
            config.excludes = [_display_glob(p, root) for p in _strings(data["exclude"], "exclude")]
        if "score-weights" in data:
            weights = data["score-weights"]
            if not isinstance(weights, dict):
                raise ConfigError("`score-weights` must be a mapping such as {critical: 30, high: 10}")
            try:
                config.score_weights = parse_weights(",".join(f"{k}={v}" for k, v in weights.items()))
            except ValueError as exc:
                raise ConfigError(f"`score-weights`: {exc}") from None
        if "trust-owners" in data:
            config.trusted_owners = _strings(data["trust-owners"], "trust-owners")
        entries = data.get("ignore") or []
        if not isinstance(entries, list):
            entries = [entries]
        for entry in entries:
            if isinstance(entry, str):
                config.ignored_rules.add(_rule_id(entry))
                continue
            if not isinstance(entry, dict) or "rule" not in entry:
                raise ConfigError("each `ignore` entry is a rule, or a mapping with `rule` and optional "
                                  "`paths` and `reason`")
            extra = set(map(str, entry)) - _IGNORE_KEYS
            if extra:
                raise ConfigError(f"unknown key(s) in an `ignore` entry: {', '.join(sorted(extra))}")
            paths = tuple(_strings(entry["paths"], "ignore.paths")) if "paths" in entry else ()
            rule = _rule_id(entry["rule"])
            if paths:
                config.suppressions.append(Suppression(rule, paths, root, str(entry.get("reason") or "")))
            else:
                config.ignored_rules.add(rule)
    except ConfigError as exc:
        raise ConfigError(f"{path}: {exc}") from None
    return config
