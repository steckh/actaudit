"""The per-repository config file: .github/actaudit.yml or .actaudit.yml."""

from __future__ import annotations

import json
import re

import pytest

from actaudit import cli
from actaudit.config import ConfigError, find_config, load_config
from actaudit.models import Severity

from .conftest import REPO_ROOT

UNPINNED_AND_INJECTION = """
on: issues
permissions: {}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: someone/action@main
      - run: echo "${{ github.event.issue.title }}"
"""


def _rules(capsys) -> list[str]:
    return [f["rule_id"] for f in json.loads(capsys.readouterr().out)["findings"]]


def test_no_config_changes_nothing(repo, capsys):
    repo.workflow(UNPINNED_AND_INJECTION)
    assert cli.main([str(repo.root), "-f", "json"]) == 1
    assert sorted(set(_rules(capsys))) == ["AA001", "AA005"]


@pytest.mark.parametrize("name", [".github/actaudit.yml", ".github/actaudit.yaml", ".actaudit.yml"])
def test_config_is_found_in_the_repository(repo, capsys, name):
    repo.workflow(UNPINNED_AND_INJECTION)
    repo.write(name, "ignore: [AA005]\n")
    assert find_config([repo.root]) == repo.root / name
    cli.main([str(repo.root), "-f", "json"])
    assert "AA005" not in _rules(capsys)


def test_config_found_from_a_file_inside_the_repository(repo):
    path = repo.workflow(UNPINNED_AND_INJECTION)
    repo.write(".github/actaudit.yml", "fail-on: none\n")
    assert find_config([path]) == repo.root / ".github/actaudit.yml"


def test_fail_on_and_min_severity(repo, capsys):
    repo.workflow(UNPINNED_AND_INJECTION)
    repo.write(".github/actaudit.yml", "fail-on: none\nmin-severity: critical\n")
    assert cli.main([str(repo.root), "-f", "json"]) == 0
    assert _rules(capsys) == ["AA001"]
    # The command line wins.
    assert cli.main([str(repo.root), "-f", "json", "--fail-on", "high", "--min-severity", "info"]) == 1
    assert "AA005" in _rules(capsys)


def test_no_config_flag_and_explicit_config(repo, tmp_path, capsys):
    repo.workflow(UNPINNED_AND_INJECTION)
    repo.write(".github/actaudit.yml", "ignore: [unpinned-uses, template-injection]\n")
    assert cli.main([str(repo.root), "-f", "json"]) == 0
    capsys.readouterr()
    assert cli.main([str(repo.root), "-f", "json", "--no-config"]) == 1
    capsys.readouterr()
    other = tmp_path / "strict.yml"
    other.write_text("min-severity: info\n", encoding="utf-8")
    assert cli.main([str(repo.root), "-f", "json", "--config", str(other)]) == 1


def test_ignore_in_some_files_only(repo, capsys):
    repo.workflow(UNPINNED_AND_INJECTION, name="a.yml")
    repo.workflow(UNPINNED_AND_INJECTION, name="b.yml")
    repo.write(".github/actaudit.yml", """\
ignore:
  - rule: template-injection
    paths: [".github/workflows/a.yml"]
    reason: the title is only echoed
""")
    cli.main([str(repo.root), "-f", "json", "--fail-on", "none"])
    report = json.loads(capsys.readouterr().out)
    injections = [f["path"] for f in report["findings"] if f["rule_id"] == "AA001"]
    assert [p.rsplit("/", 1)[-1] for p in injections] == ["b.yml"]
    assert report["summary"]["suppressed"] == 1


def test_exclude_and_trust_owners(repo, capsys):
    repo.workflow(UNPINNED_AND_INJECTION, name="skip.yml")
    repo.workflow(UNPINNED_AND_INJECTION.replace("someone/action@main", "someone/action@v1"), name="keep.yml")
    repo.write(".github/actaudit.yml", "exclude: ['.github/workflows/skip.yml']\ntrust-owners: someone\n")
    cli.main([str(repo.root), "-f", "json", "--fail-on", "none"])
    report = json.loads(capsys.readouterr().out)
    assert {f["path"].rsplit("/", 1)[-1] for f in report["findings"]} == {"keep.yml"}
    assert "AA005" not in {f["rule_id"] for f in report["findings"]}  # a trusted owner's tag is fine


@pytest.mark.parametrize(("text", "error"), [
    ("colour: red\n", "unknown setting"),
    ("fail-on: severe\n", "not a severity"),
    ("ignore: [AA999]\n", "unknown rule"),
    ("ignore:\n  - rule: AA001\n    path: x\n", "unknown key"),
    ("exclude: 3\n", "list of strings"),
    ("- just\n- a list\n", "mapping"),
    ("a: [unclosed\n", "can't read"),
    ("score-weights: {critical: 500}\n", "between 0 and 100"),
    ("score-weights: {fatal: 5}\n", "score-weights"),
    ("score-weights: 5\n", "mapping"),
])
def test_invalid_config_is_a_clear_error(repo, capsys, text, error):
    repo.workflow(UNPINNED_AND_INJECTION)
    path = repo.write(".github/actaudit.yml", text)
    with pytest.raises(ConfigError, match=error):
        load_config(path)
    assert cli.main([str(repo.root)]) == 2
    assert error in capsys.readouterr().err


def test_empty_config_is_fine(repo):
    path = repo.write(".github/actaudit.yml", "# nothing yet\n")
    config = load_config(path)
    assert config.min_severity is None and not config.fail_on_set


def test_fail_on_none_in_config(repo):
    config = load_config(repo.write(".actaudit.yml", "fail-on: none\nmin-severity: MEDIUM\n"))
    assert config.fail_on_set and config.fail_on is None
    assert config.min_severity is Severity.MEDIUM


# --- pre-commit --------------------------------------------------------------------------


def test_pre_commit_hook_definition():
    from ruamel.yaml import YAML

    [hook] = YAML(typ="safe").load((REPO_ROOT / ".pre-commit-hooks.yaml").read_text(encoding="utf-8"))
    assert hook["id"] == "actaudit"
    assert hook["entry"].split()[:2] == ["actaudit", "scan"]
    assert hook["language"] == "python"
    assert hook["pass_filenames"] is False  # the whole repository: callers and callees are analyzed together
    files = re.compile(hook["files"])
    for path in (".github/workflows/ci.yml", ".github/workflows/release.yaml", "action.yml",
                 ".github/actions/setup/action.yaml", ".github/actaudit.yml", ".actaudit.yml"):
        assert files.search(path), path
    for path in ("src/app.py", "docker-compose.yml", ".github/dependabot.yml"):
        assert not files.search(path), path


def test_score_weights_from_config(repo, capsys):
    repo.workflow(UNPINNED_AND_INJECTION)
    repo.write(".github/actaudit.yml", "score-weights: {critical: 30, low: 0}\n")
    cli.main([str(repo.root), "-f", "json", "--score", "--fail-on", "none"])
    weights = json.loads(capsys.readouterr().out)["score"]["weights"]
    assert (weights["critical"], weights["high"], weights["low"]) == (30, 10, 0)
    # --score-weights on the command line wins.
    cli.main([str(repo.root), "-f", "json", "--score", "--fail-on", "none", "--score-weights", "critical=5"])
    assert json.loads(capsys.readouterr().out)["score"]["weights"]["critical"] == 5
