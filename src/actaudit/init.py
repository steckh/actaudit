"""`actaudit init`: write a starter config file and, optionally, a workflow that runs actaudit in CI."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from .config import CONFIG_FILES
from .scanner import ScanResult, find_repo_root

# The pins used in the generated workflow; README.md shows the same ones (a test keeps them in step).
CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1"
ACTAUDIT = "steckh/actaudit@50a4379b87e4634d5d1f50df9c853390f6749951 # v0.1.0"
UPLOAD_SARIF = "github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934 # v4.39.5"

CONFIG_PATH = ".github/actaudit.yml"
WORKFLOW_PATH = ".github/workflows/actaudit.yml"

WORKFLOW = f"""\
# Checks this repository's workflows for exploitable problems on every push and pull request.
# Findings appear under Security > Code scanning and as annotations on pull request lines.
name: Workflow security
on:
  push:
    branches: [{{branch}}]
  pull_request:

permissions:
  contents: read

jobs:
  actaudit:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # to upload SARIF
    steps:
      - uses: {CHECKOUT}
        with:
          persist-credentials: false
      - uses: {ACTAUDIT}
        with:
          fail-on: high
      - uses: {UPLOAD_SARIF}
        if: always()
        with:
          sarif_file: actaudit.sarif
"""

_REMOTE = re.compile(r"github\.com[:/]+([A-Za-z0-9-]+)/", re.IGNORECASE)
_TEST_DIRS = re.compile(r"(?:^|/)(?:tests?|fixtures?|examples?|samples?|testdata|docs?)/", re.IGNORECASE)


@dataclass
class InitResult:
    root: Path
    written: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)  # already there; left alone


def existing_config(root: Path) -> Path | None:
    return next((root / name for name in CONFIG_FILES if (root / name).is_file()), None)


def _owner(root: Path) -> str | None:
    """The GitHub owner of the `origin` remote, read from .git/config without running git."""
    config = root / ".git" / "config"
    try:
        text = config.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    section = re.search(r'\[remote "origin"\](.*?)(?:\n\[|\Z)', text, re.DOTALL)
    match = _REMOTE.search(section.group(1) if section else "")
    return match.group(1) if match else None


def _default_branch(root: Path) -> str:
    for candidate in ("main", "master"):
        if (root / ".git" / "refs" / "heads" / candidate).exists():
            return candidate
    try:
        ref = (root / ".git" / "HEAD").read_text(encoding="utf-8").strip()
    except OSError:
        return "main"
    name = ref.removeprefix("ref: refs/heads/")
    return name if name != ref and re.fullmatch(r"[\w./-]+", name) else "main"


def _test_data_dirs(result: ScanResult, root: Path) -> list[str]:
    """Directories outside .github whose workflow files look like test data rather than the project's own CI."""
    dirs: Counter[str] = Counter()
    here = Path.cwd()
    for display in result.files:
        try:
            posix = (here / display).resolve().relative_to(root).as_posix()
        except (OSError, ValueError):
            continue
        match = None if posix.startswith(".github/") else _TEST_DIRS.search(posix)
        if match:
            dirs[posix[:match.end()]] += 1
    return [f"{d}*" for d, _ in dirs.most_common(5)]


def render_config(suggested: list[str], owner: str | None) -> str:
    """A commented starter config: the defaults, plus suggestions drawn from the repository."""
    lines = [
        "# actaudit settings for this repository; see https://github.com/steckh/actaudit#usage",
        "# Command-line options win over these. Delete a line to get the default back.",
        "",
        "# Hide findings below this severity: info, low, medium, high or critical.",
        "min-severity: low",
        "",
        "# Exit with status 1 (fail CI) on findings at least this severe, or `none`.",
        "fail-on: high",
    ]
    lines += ["", "# Files to skip, as globs relative to the repository root."]
    if suggested:
        lines.append("# These directories hold workflow files that look like test data:")
        lines.append("exclude:")
        lines += [f'  - "{glob}"' for glob in suggested]
    else:
        lines.append('# exclude: ["tests/fixtures/*"]')
    lines += ["", "# Owners whose actions you trust like GitHub's own when checking pins (e.g. your organization)."]
    lines.append(f"# trust-owners: [{owner or 'my-org'}]")
    lines += [
        "",
        "# Rules to turn off everywhere, or only in some files with the reason on record.",
        "# ignore:",
        "#   - AA005",
        "#   - rule: untrusted-checkout",
        '#     paths: [".github/workflows/benchmark.yml"]',
        "#     reason: runs only after a maintainer approves it",
        "",
        "# To silence one reviewed finding, put `# actaudit: ignore[AA001]` on its line instead.",
    ]
    return "\n".join(lines) + "\n"


def initialize(target: Path, *, workflow: bool, force: bool, result: ScanResult | None) -> InitResult:
    root = find_repo_root(target.resolve())
    done = InitResult(root)
    existing = existing_config(root)
    if existing is not None and not force:
        done.skipped.append(existing.relative_to(root).as_posix())
    else:
        path = existing or root / CONFIG_PATH
        path.parent.mkdir(parents=True, exist_ok=True)
        suggested = _test_data_dirs(result, root) if result is not None else []
        path.write_text(render_config(suggested, _owner(root)), encoding="utf-8")
        done.written.append(path.relative_to(root).as_posix())
    if workflow:
        path = root / WORKFLOW_PATH
        if path.exists() and not force:
            done.skipped.append(WORKFLOW_PATH)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(WORKFLOW.format(branch=_default_branch(root)), encoding="utf-8")
            done.written.append(WORKFLOW_PATH)
    return done
