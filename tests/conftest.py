from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from actaudit.models import Finding, Severity
from actaudit.scanner import ScanResult, scan

REPO_ROOT = Path(__file__).resolve().parent.parent
LAB = REPO_ROOT / "lab"


class Repo:
    """A throwaway repository: write workflow files into it and scan them."""

    def __init__(self, root: Path):
        self.root = root
        (root / ".github" / "workflows").mkdir(parents=True)

    def write(self, relative: str, content: str) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(content).lstrip("\n"), encoding="utf-8")
        return path

    def workflow(self, content: str, name: str = "wf.yml") -> Path:
        return self.write(f".github/workflows/{name}", content)

    def scan(self, **kwargs) -> ScanResult:
        kwargs.setdefault("min_severity", Severity.INFO)
        result = scan([self.root], display_base=self.root, **kwargs)
        assert result.errors == [], result.errors
        return result

    def findings(self, rule: str | None = None, **kwargs) -> list[Finding]:
        found = self.scan(**kwargs).findings
        return [f for f in found if rule in (None, f.rule_id, f.rule_name)]


@pytest.fixture
def repo(tmp_path: Path) -> Repo:
    return Repo(tmp_path)
