"""Source files of any codebase: finding them, telling their language, and reading them safely."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

MAX_BYTES = 1_000_000  # bigger files are generated, vendored or data: skipped
SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env", "__pycache__", ".tox", ".nox", ".mypy_cache",
    ".pytest_cache", ".ruff_cache", "site-packages", "dist", "build", ".next", ".nuxt", "vendor", "target",
    ".gradle", ".idea", ".vscode", "coverage", "htmlcov", ".terraform", "bower_components", ".yarn", ".pnpm-store",
    ".cache", "Pods", "DerivedData", ".eggs",
})
# Generated or third-party text that never holds a project's own secrets or code worth reporting.
_SKIP_FILES = frozenset({
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "pipfile.lock", "cargo.lock", "go.sum",
    "composer.lock", "gemfile.lock", "uv.lock", "pdm.lock", "bun.lockb", "packages.lock.json", "mix.lock",
    "flake.lock", "podfile.lock", "pubspec.lock",
})
_SKIP_SUFFIXES = (".min.js", ".min.css", ".map", ".svg", ".lock", ".pdf", ".ipynb", ".snap", ".pem.pub")
_BINARY_SUFFIXES = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tif", ".tiff", ".zip", ".gz", ".tgz", ".bz2", ".xz",
    ".7z", ".rar", ".jar", ".war", ".class", ".so", ".dll", ".dylib", ".exe", ".bin", ".o", ".a", ".pyc", ".whl",
    ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp3", ".mp4", ".mov", ".avi", ".wav", ".ogg", ".flac", ".webm",
    ".psd", ".sqlite", ".db", ".parquet", ".npy", ".npz", ".pkl", ".pt", ".onnx", ".h5", ".tflite", ".wasm",
})
_SHEBANG = re.compile(rb"^#!\s*(?:/usr)?(?:/local)?/bin/(?:env\s+(?:-\S+\s+)*)?(\w+)")
_PYTHON_SHEBANG = re.compile(r"python(?:\d(?:\.\d+)?)?$")
_SHELL_SHEBANG = frozenset({"sh", "bash", "dash", "ksh", "zsh", "ash"})


def language_of(path: Path, head: bytes = b"") -> str:
    """`python`, `shell`, `dockerfile` or `text` (every other text file: scanned for secrets only)."""
    name = path.name.lower()
    suffix = path.suffix.lower()
    if suffix in (".py", ".pyw"):
        return "python"
    if suffix in (".sh", ".bash", ".ksh", ".zsh"):
        return "shell"
    if name in ("dockerfile", "containerfile") or name.startswith(("dockerfile.", "containerfile.")) \
            or suffix in (".dockerfile", ".containerfile"):
        return "dockerfile"
    match = _SHEBANG.match(head)
    if match:
        interpreter = match.group(1).decode("ascii", "replace")
        if _PYTHON_SHEBANG.match(interpreter):
            return "python"
        if interpreter in _SHELL_SHEBANG:
            return "shell"
    return "text"


def wanted(path: Path) -> bool:
    name = path.name.lower()
    if name in _SKIP_FILES or name.endswith(_SKIP_SUFFIXES):
        return False
    return path.suffix.lower() not in _BINARY_SUFFIXES


def discover(target: Path) -> list[Path]:
    """Every candidate source file under `target` (or `target` itself), in a stable order."""
    if target.is_file():
        return [target]
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(target):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.endswith(".egg-info"))
        found += [Path(dirpath) / f for f in sorted(filenames) if wanted(Path(f))]
    return found


def read_text(path: Path) -> str | None:
    """The file as text, or None when it is too big, binary or unreadable."""
    try:
        if path.stat().st_size > MAX_BYTES:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\0" in data[:8192]:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")  # still text; positions stay right for ASCII-heavy code


@dataclass(eq=False)
class SourceFile:
    """A source file being analysed, with the same quoting interface as `yamlio.Document`."""

    path: Path
    display: str
    language: str
    text: str
    root: Path = field(default_factory=Path)
    lines: list[str] = field(default_factory=list, repr=False)
    extra_sources: dict[str, list[str]] = field(default_factory=dict, repr=False)  # see analyze_file
    _secrets: frozenset[str] | None = field(default=None, init=False, repr=False)

    def __post_init__(self) -> None:
        if not self.lines:
            self.lines = self.text.splitlines()

    @property
    def test_data(self) -> bool:
        return is_test_path(self.display)

    def line(self, number: int) -> str:
        return self.lines[number - 1] if 1 <= number <= len(self.lines) else ""

    def quote(self, number: int) -> str:
        return self.mask(self.line(number))

    def mask(self, text: str) -> str:
        from ..credentials import mask
        from .secrets import secret_values

        if self._secrets is None:
            self._secrets = frozenset(secret_values(self))
        return mask(text, self._secrets) if self._secrets else text


def is_test_path(display: str) -> bool:
    """Under a tests/fixtures/examples directory: code that demonstrates rather than runs."""
    parts = {p.lower() for p in Path(display).parts[:-1]}
    stem = Path(display).name.lower()
    return bool(parts & _TEST_DIRS) or any(_TEST_DIR_NAME.search(p) for p in parts) \
        or stem.startswith(("test_", "testing_")) or stem.endswith(("_test.py", "_test.go")) or stem == "conftest.py"


_TEST_DIR_NAME = re.compile(r"(?:^|[-_.])tests?$|^tests?[-_.]")  # visual-tests, integration_tests, test-utils


def module_name(path: Path) -> str:
    """The name Python imports `path` by: up through every directory that is a package (has `__init__.py`).

    `src/app/dao/users.py` is `app.dao.users` when `app` and `dao` are packages; a package's `__init__.py` keeps
    the `.__init__` suffix.
    """
    parts = [path.stem]
    directory = path.parent
    while _is_package(directory) and len(parts) < 32:
        parts.append(directory.name)
        directory = directory.parent
    return ".".join(reversed(parts))


@lru_cache(maxsize=4096)
def _is_package(directory: Path) -> bool:
    return (directory / "__init__.py").is_file() and directory.name.isidentifier()


@dataclass(eq=False)
class Snippets:
    """Enough of a file to build findings in it from another process: its display path and some quoted lines."""

    display: str
    lines: dict[int, str]

    @property
    def test_data(self) -> bool:
        return is_test_path(self.display)

    def quote(self, number: int) -> str:
        return self.lines.get(number, "")


_TEST_DIRS = frozenset({
    "test", "tests", "testing", "testdata", "test_data", "fixtures", "fixture", "examples", "example", "samples",
    "sample", "demo", "demos", "docs", "doc", "spec", "specs", "__tests__", "e2e", "mocks", "mock", "benchmarks",
    "t", "unit", "unittests", "integration_tests",
})


@dataclass
class FileResult:
    """What a worker process sends back for one file: findings, and only what the parent needs besides."""

    display: str
    language: str
    findings: list[Any] = field(default_factory=list)
    markers: dict[int, str] = field(default_factory=dict)  # lines with an `actaudit:` comment, for suppressions
    error: str | None = None
    export: Any = None  # python.Export, for following calls from other files
    snippets: dict[int, str] = field(default_factory=dict)  # quoted lines of exported sinks
