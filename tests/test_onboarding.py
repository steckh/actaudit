"""First-run experience: `actaudit init`, typo'd commands and the pointers after a report."""

from __future__ import annotations

import re

import pytest

from actaudit import cli
from actaudit.config import load_config
from actaudit.init import ACTAUDIT, CHECKOUT, UPLOAD_SARIF, render_config

from .conftest import REPO_ROOT

INJECTION = """
    on: issues
    jobs:
      greet:
        runs-on: ubuntu-latest
        steps:
          - run: echo "${{ github.event.issue.title }}"
"""


def test_init_writes_a_config_that_loads(repo, capsys, monkeypatch):
    repo.workflow(INJECTION)
    repo.write("tests/fixtures/.github/workflows/bad.yml", INJECTION)
    (repo.root / ".git").mkdir()
    (repo.root / ".git" / "config").write_text('[remote "origin"]\n\turl = git@github.com:acme-corp/widgets.git\n')
    monkeypatch.chdir(repo.root)
    assert cli.main(["init"]) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "Wrote .github/actaudit.yml" in out
    assert "actaudit init --workflow" in out
    config = load_config(repo.root / ".github" / "actaudit.yml")
    assert config.excludes == ["tests/*"]  # the workflows under tests/ look like test data
    text = (repo.root / ".github" / "actaudit.yml").read_text()
    assert "# trust-owners: [acme-corp]" in text
    assert "in 1 of 1 file" in out  # the summary already applies the new settings


def test_init_keeps_existing_files_unless_forced(repo, capsys):
    repo.write(".github/actaudit.yml", "fail-on: critical\n")
    assert cli.main(["init", str(repo.root), "--workflow"]) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "Kept .github/actaudit.yml" in out
    assert "Wrote .github/workflows/actaudit.yml" in out
    assert (repo.root / ".github" / "actaudit.yml").read_text() == "fail-on: critical\n"
    assert cli.main(["init", str(repo.root), "--workflow"]) == cli.EXIT_OK
    assert "Kept .github/workflows/actaudit.yml" in capsys.readouterr().out
    assert cli.main(["init", str(repo.root), "--force"]) == cli.EXIT_OK
    assert "fail-on: high" in (repo.root / ".github" / "actaudit.yml").read_text()


def test_generated_workflow_passes_its_own_audit(repo, capsys):
    assert cli.main(["init", str(repo.root), "--workflow"]) == cli.EXIT_OK
    capsys.readouterr()
    assert cli.main([str(repo.root / ".github" / "workflows" / "actaudit.yml"), "--min-severity", "info"]) == 0
    assert "No issues found" in capsys.readouterr().out


def test_init_needs_a_directory(tmp_path, capsys):
    assert cli.main(["init", str(tmp_path / "missing")]) == cli.EXIT_ERROR
    assert "not a directory" in capsys.readouterr().err


def test_starter_config_is_valid_without_suggestions(tmp_path):
    path = tmp_path / "actaudit.yml"
    path.write_text(render_config([], None))
    config = load_config(path)
    assert config.excludes == [] and config.fail_on_set


def test_readme_shows_the_same_pins_as_init():
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    for pin in (CHECKOUT, ACTAUDIT, UPLOAD_SARIF):
        assert pin in readme


@pytest.mark.parametrize(("typed", "meant"), [("scna", "scan"), ("exlpain", "explain"), ("reprot", "report"),
                                              ("int", "init")])
def test_mistyped_command(typed, meant, capsys):
    assert cli.main([typed]) == cli.EXIT_ERROR
    assert f"did you mean `actaudit {meant}`" in capsys.readouterr().err


def test_a_directory_named_like_a_command_is_scanned(tmp_path, capsys, monkeypatch):
    (tmp_path / "scna").mkdir()
    monkeypatch.chdir(tmp_path)
    assert cli.main(["scna"]) == cli.EXIT_OK
    assert "did you mean" not in capsys.readouterr().err


def test_next_steps_after_findings(repo, capsys):
    repo.workflow(INJECTION)
    cli.main([str(repo.root), "--no-color"])
    out = capsys.readouterr().out
    assert "> Read about a rule and how to fix it: `actaudit explain AA001`" in out
    assert "`actaudit fix --write`" in out


def test_no_hints_in_files_or_machine_formats(repo, capsys, tmp_path):
    repo.workflow(INJECTION)
    cli.main([str(repo.root), "-f", "json"])
    assert "actaudit explain" not in capsys.readouterr().out
    cli.main([str(repo.root), "-o", str(tmp_path / "out.txt")])
    assert "actaudit explain" not in (tmp_path / "out.txt").read_text()


def test_nothing_found_explains_where_it_looked(tmp_path, capsys):
    (tmp_path / "logo.png").write_bytes(b"\x89PNG\r\n")
    cli.main([str(tmp_path)])
    out = capsys.readouterr().out
    assert "No files to check found." in out
    assert re.search(r"looks for workflows in \.github/workflows/", out)


def test_workflows_scope_still_says_when_there_are_none(tmp_path, capsys):
    (tmp_path / "app.py").write_text("print('hi')\n")
    cli.main([str(tmp_path), "--scope", "workflows"])
    assert "No files to check found." in capsys.readouterr().out


def test_compact_format(repo, capsys):
    repo.workflow(INJECTION)
    assert cli.main([str(repo.root), "-f", "compact"]) == cli.EXIT_FINDINGS
    lines = capsys.readouterr().out.splitlines()
    assert re.fullmatch(r".*wf\.yml:6:\d+: critical AA001 template-injection: `\$\{\{ github\.event\.issue\.title }}` "
                        r"is pasted into a shell script before it runs\.", lines[1])
    assert lines[-1].startswith("Found 2 issues")


def test_explain_wraps_prose_but_not_code(capsys, monkeypatch):
    monkeypatch.setenv("COLUMNS", "60")
    assert cli.main(["explain", "AA001"]) == cli.EXIT_OK
    out = capsys.readouterr().out
    code = out[out.index("```yaml"):out.index("```", out.index("```yaml") + 3)]
    prose = out[out.index("\n\n"):out.index("References")].replace(code, "")  # the title and URLs can't wrap
    assert max(map(len, prose.splitlines())) <= 60
    assert "    TITLE: ${{ github.event.issue.title }}" in code


def _fetch_into(dest, workflow, focus=None):
    from actaudit.remote import FetchedRepository

    def fake(spec, path, token=None, **_):
        target = path / ".github" / "workflows" / "wf.yml"
        target.parent.mkdir(parents=True)
        target.write_text(workflow)
        other = path / ".github" / "workflows" / "other.yml"
        other.write_text(workflow)
        dest.append(spec)
        return FetchedRepository("octo", "repo", "main", [".github/workflows/other.yml", ".github/workflows/wf.yml"],
                                 focus=focus)
    return fake


def test_a_github_link_in_place_of_a_path(monkeypatch, capsys):
    import textwrap
    asked = []
    monkeypatch.setattr(cli, "fetch_repository", _fetch_into(asked, textwrap.dedent(INJECTION)))
    assert cli.main(["https://github.com/octo/repo", "-f", "compact"]) == cli.EXIT_FINDINGS
    assert asked == ["https://github.com/octo/repo"]
    assert "other.yml" in capsys.readouterr().out


def test_a_link_to_one_workflow_reports_that_file(monkeypatch, capsys):
    import textwrap
    monkeypatch.setattr(cli, "fetch_repository",
                        _fetch_into([], textwrap.dedent(INJECTION), focus=".github/workflows/wf.yml"))
    cli.main(["https://github.com/octo/repo/blob/main/.github/workflows/wf.yml", "-f", "compact"])
    captured = capsys.readouterr()
    assert "wf.yml" in captured.out and "other.yml" not in captured.out
    assert "Reporting .github/workflows/wf.yml only" in captured.err


def test_owner_slash_repo_without_such_a_directory(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert cli.main(["octo/repo"]) == cli.EXIT_ERROR
    assert "actaudit --repo octo/repo" in capsys.readouterr().err


def test_link_and_paths_together_is_an_error(tmp_path, capsys):
    with pytest.raises(SystemExit):
        cli.main(["https://github.com/octo/repo", str(tmp_path)])
