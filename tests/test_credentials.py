"""Hardcoded credentials must never appear in full in actaudit's own output (found by CodeQL on 0.2.0)."""

from __future__ import annotations

import pytest

from actaudit import cli
from actaudit.credentials import find_credentials, mask, redact
from actaudit.fix import plan_fixes
from actaudit.yamlio import Document

# Assembled at runtime so the test source holds no token-shaped string for secret scanners to flag.
TOKEN = "ghp_" + "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6"
PASSWORD = "Xk29vLq7" + "Rt55zz"

WORKFLOW = f"""
on: issues
jobs:
  a:
    runs-on: ubuntu-latest
    env:
      DB_PASSWORD: {PASSWORD}
    steps:
      - run: |
          curl -H "Authorization: token {TOKEN}" "https://example.com/${{{{ github.event.issue.title }}}}"
"""


@pytest.mark.parametrize("fmt", ["text", "json", "sarif", "html"])
def test_credentials_are_masked_in_every_output_format(repo, tmp_path, capsys, fmt):
    repo.workflow(WORKFLOW)
    out = tmp_path / f"report.{fmt}"
    cli.main(["scan", str(repo.root), "--format", fmt, "--min-severity", "info", "--no-color", "-o", str(out)])
    capsys.readouterr()
    report = out.read_text(encoding="utf-8")
    assert TOKEN not in report and PASSWORD not in report
    assert redact(TOKEN) in report  # the finding is still there, with the token shortened


def test_other_findings_on_a_credential_line_do_not_quote_it(repo):
    repo.workflow(WORKFLOW)
    findings = repo.findings()
    on_line = [f for f in findings if f.location.line == 9]
    assert {f.rule_id for f in on_line} >= {"AA001", "AA010"}  # the injection is reported too
    for finding in findings:
        assert TOKEN not in finding.snippet and PASSWORD not in finding.snippet
        assert all(TOKEN not in d and PASSWORD not in d for d in finding.details)


def test_fix_diff_masks_credentials_but_the_written_file_keeps_them(repo):
    path = repo.workflow(WORKFLOW)
    result = plan_fixes([repo.root])
    [plan] = result.changed
    assert TOKEN not in plan.diff() and redact(TOKEN) in plan.diff()
    assert TOKEN in plan.new_text  # only the display is masked
    assert TOKEN in path.read_text(encoding="utf-8")


def test_private_key_body_is_masked(tmp_path):
    body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7"
    text = (
        "on: push\n"
        "jobs:\n"
        "  a:\n"
        "    runs-on: ubuntu-latest\n"
        "    env:\n"
        "      KEY: |\n"
        "        -----BEGIN PRIVATE KEY-----\n"
        f"        {body}\n"
        "        -----END PRIVATE KEY-----\n"
        "    steps:\n"
        "      - run: echo hi\n"
    )
    from actaudit.yamlio import load_yaml

    path = tmp_path / "wf.yml"
    path.write_text(text, encoding="utf-8")
    data, lines = load_yaml(path)
    doc = Document(path, "wf.yml", "workflow", data, lines)
    assert body not in doc.quote(8) and body[:6] in doc.quote(8)
    assert doc.line(8).strip() == body  # analysis still sees the real text


def test_mask_redacts_longest_first():
    assert mask("a abcdefghij b", frozenset({"abcdefghij", "abcdefgh"})) == "a abcdef... b"
    assert [c.label for c in find_credentials({"env": {"X": TOKEN}})] == ["GitHub personal access token"]
