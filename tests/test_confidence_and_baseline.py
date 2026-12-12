"""Finding categories, confidence, attack paths and impact; baseline comparison."""

from __future__ import annotations

import json

from actaudit.baseline import compare, entries_from_report
from actaudit.cli import main
from actaudit.models import Category, Confidence, Severity
from actaudit.reporting import render_json, render_sarif, render_text

ISSUE_WORKFLOW = """
    on: issues
    permissions:
      contents: write
      issues: write
    jobs:
      triage:
        runs-on: ubuntu-latest
        steps:
          - id: meta
            env:
              TITLE: ${{ github.event.issue.title }}
            run: echo "title=$TITLE" >> "$GITHUB_OUTPUT"
          - env:
              TOKEN: ${{ secrets.NPM_TOKEN }}
            run: ./publish "${{ steps.meta.outputs.title }}"
"""


def test_confirmed_flow_has_path_impact_and_high_confidence(repo):
    repo.workflow(ISSUE_WORKFLOW)
    [finding] = repo.findings("AA001")
    assert finding.category is Category.DATA_FLOW
    assert finding.confidence is Confidence.HIGH
    assert finding.flow == [
        "github.event.issue.title (issue title)",
        "env.TITLE",
        "steps.meta.outputs.title",
        "shell script in step `./publish \"${{ steps.meta.outputs.title }}\"` (line 15)",
    ]
    assert "GITHUB_TOKEN can write: contents, issues" in finding.impact
    assert "secrets: NPM_TOKEN" in finding.impact


def test_heredoc_output_is_an_inferred_potential_flow(repo):
    repo.workflow("""
        on: issue_comment
        jobs:
          parse:
            runs-on: ubuntu-latest
            steps:
              - id: p
                env:
                  BODY: ${{ github.event.comment.body }}
                run: |
                  {
                    echo "cmd<<EOF"
                    echo "$BODY"
                    echo "EOF"
                  } >> "$GITHUB_OUTPUT"
              - run: make ${{ steps.p.outputs.cmd }}
    """)
    [finding] = repo.findings("AA001")
    assert finding.severity is Severity.CRITICAL
    assert finding.confidence is Confidence.MEDIUM
    assert finding.category is Category.POTENTIAL_DATA_FLOW
    assert "inferred from shell script text" in finding.confidence_reason


def test_fork_only_flow_impact_says_no_secrets(repo):
    repo.workflow("""
        on: pull_request
        jobs:
          lint:
            runs-on: ubuntu-latest
            steps:
              - run: echo "${{ github.event.pull_request.title }}"
    """)
    [finding] = repo.findings("AA001")
    assert finding.severity is Severity.MEDIUM
    assert finding.category is Category.DATA_FLOW
    assert "read-only GITHUB_TOKEN and no secrets" in finding.impact[0]


def test_dormant_flow_is_potential_not_confirmed(repo):
    repo.workflow("""
        on: push
        jobs:
          t:
            runs-on: ubuntu-latest
            steps:
              - run: echo "${{ github.event.issue.title }}"
    """)
    [finding] = repo.findings("AA001")
    assert finding.severity is Severity.LOW
    assert finding.category is Category.POTENTIAL_DATA_FLOW
    assert finding.impact == []


def test_configuration_and_informational_categories(repo):
    repo.workflow("""
        on: push
        permissions:
          contents: read
        jobs:
          t:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/checkout@v7
              - uses: some-org/tool@main
    """)
    by_line = {f.location.line: f for f in repo.findings("AA005")}
    assert by_line[8].category is Category.INFORMATIONAL
    assert by_line[9].category is Category.CONFIGURATION


def test_reports_carry_the_new_fields(repo):
    repo.workflow(ISSUE_WORKFLOW)
    result = repo.scan()
    text = render_text(result)
    assert "[data-flow, high confidence]" in text
    assert "   -> env.TITLE" in text
    assert "impact: secrets: NPM_TOKEN" in text
    [item] = [f for f in json.loads(render_json(result))["findings"] if f["rule_id"] == "AA001"]
    assert item["category"] == "data-flow" and item["confidence"] == "high"
    assert item["flow"][1] == "env.TITLE" and len(item["fingerprint"]) == 24
    sarif = json.loads(render_sarif(result))["runs"][0]["results"]
    [aa001] = [r for r in sarif if r["ruleId"] == "AA001"]
    assert aa001["properties"]["category"] == "data-flow"
    assert "path: github.event.issue.title" in aa001["message"]["text"]


def test_fingerprint_survives_moved_lines(repo):
    path = repo.workflow(ISSUE_WORKFLOW)
    before = {f.fingerprint for f in repo.findings()}
    path.write_text("# a comment that shifts every line\n" + path.read_text(encoding="utf-8"), encoding="utf-8")
    after = {f.fingerprint for f in repo.findings()}
    assert before == after


def test_baseline_marks_new_unchanged_and_resolved(repo):
    path = repo.workflow(ISSUE_WORKFLOW)
    old = entries_from_report(json.loads(render_json(repo.scan())))
    text = path.read_text(encoding="utf-8").replace("./publish", "./publish --title ${{ github.event.issue.body }}")
    path.write_text(text, encoding="utf-8")
    current = repo.scan().findings
    diff = compare(current, old)
    assert {f.status for f in current if f.rule_id == "AA001"} == {"new"}
    assert any("issue.body" in f.message for f in diff.new)
    # the edited line changed, so its old finding counts as resolved and the rewritten one as new
    assert [e.rule_id for e in diff.resolved] == ["AA001"]


def test_cli_baseline_only_fails_on_new_findings(repo, tmp_path, capsys):
    repo.workflow(ISSUE_WORKFLOW)
    baseline = tmp_path / "baseline.json"
    assert main([str(repo.root), "-f", "json", "-o", str(baseline)]) == 1  # critical findings
    capsys.readouterr()
    assert main([str(repo.root), "--baseline", str(baseline), "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "No new issues" in out and "unchanged and hidden" in out

    repo.workflow(ISSUE_WORKFLOW.replace("on: issues", "on: issue_comment"), name="second.yml")
    assert main([str(repo.root), "--baseline", str(baseline), "--no-color"]) == 1
    out = capsys.readouterr().out
    assert " NEW" in out and "second.yml" in out


def test_compare_command(tmp_path, capsys):
    def report(findings):
        return json.dumps({"findings": findings})

    base = {"fingerprint": "a" * 24, "rule_id": "AA001", "severity": "high", "path": "x.yml", "line": 3,
            "message": "First. Reason."}
    (tmp_path / "old.json").write_text(report([base]), encoding="utf-8")
    worse = {**base, "severity": "critical"}
    added = {**base, "fingerprint": "b" * 24, "line": 9, "severity": "low"}
    (tmp_path / "new.json").write_text(report([worse, added]), encoding="utf-8")
    assert main(["compare", str(tmp_path / "old.json"), str(tmp_path / "new.json")]) == 1
    out = capsys.readouterr().out
    assert "New (1):" in out and "high -> critical" in out and "Resolved (0):" in out
    assert main(["compare", str(tmp_path / "old.json"), str(tmp_path / "old.json")]) == 0


def test_bad_baseline_is_a_usage_error(repo, tmp_path, capsys):
    repo.workflow(ISSUE_WORKFLOW)
    bad = tmp_path / "bad.json"
    bad.write_text("[1, 2]", encoding="utf-8")
    assert main([str(repo.root), "--baseline", str(bad)]) == 2
    assert "not an actaudit JSON report" in capsys.readouterr().err
