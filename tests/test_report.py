"""The HTML report, the posture overview and the security score."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone

import pytest

from actaudit import cli
from actaudit.html_report import render_html
from actaudit.models import Confidence, Finding, Location, Severity
from actaudit.posture import build_posture
from actaudit.score import RULE_CAP, compute_score, parse_weights

from .conftest import LAB


def _finding(severity: Severity, rule: str = "AA001", confidence: Confidence = Confidence.HIGH) -> Finding:
    return Finding(rule, "rule-name", severity, Location("wf.yml", 1, 1), "Message.", confidence=confidence)


# --- score -------------------------------------------------------------------------------------------------------


def test_no_findings_is_a_perfect_score():
    score = compute_score([])
    assert (score.value, score.grade, score.lines) == (100, "A", [])


def test_points_depend_on_severity_and_confidence():
    score = compute_score([_finding(Severity.HIGH), _finding(Severity.MEDIUM, "AA002", Confidence.MEDIUM),
                           _finding(Severity.LOW, "AA003", Confidence.LOW), _finding(Severity.INFO, "AA004")])
    assert {line.rule_id: line.points for line in score.lines} == {"AA001": 10, "AA002": 3, "AA003": 0.5}
    assert score.value == 86 and score.grade == "B"


def test_repeats_of_a_rule_cost_less():
    score = compute_score([_finding(Severity.MEDIUM)] * 3 + [_finding(Severity.HIGH)])
    [line] = score.lines
    assert line.points == pytest.approx(10 + 4 / 2 + 4 / 3 + 4 / 4)  # most costly first
    assert score.value == 86


def test_one_rule_cannot_cost_more_than_the_cap():
    score = compute_score([_finding(Severity.CRITICAL)] * 9)
    [line] = score.lines
    assert line.points == RULE_CAP and line.uncapped == pytest.approx(25 * sum(1 / n for n in range(1, 10)))
    assert line.capped and score.value == 60 and score.grade == "D"


def test_a_critical_finding_caps_the_grade():
    score = compute_score([_finding(Severity.CRITICAL)])
    assert score.value == 75 and score.grade == "D" and score.capped_by_critical
    assert "capped at D" in score.explain()[-1]


def test_custom_weights():
    weights = parse_weights("critical=30, low=0")
    assert weights[Severity.CRITICAL] == 30 and weights[Severity.HIGH] == 10 and weights[Severity.LOW] == 0
    assert compute_score([_finding(Severity.CRITICAL)], weights).value == 70
    assert compute_score([_finding(Severity.LOW)], weights).lines == []


@pytest.mark.parametrize("text", ["critical", "critical=x", "bogus=3", "high=101", "low=-1"])
def test_bad_weights(text):
    with pytest.raises(ValueError):
        parse_weights(text)


# --- posture -----------------------------------------------------------------------------------------------------


def test_posture_overview(repo):
    sha = "a" * 40
    repo.workflow(f"""
        on: [pull_request_target, push]
        permissions:
          contents: read
        jobs:
          build:
            runs-on: [self-hosted, linux]
            permissions:
              pull-requests: write
            container: node:22
            services:
              db:
                image: postgres@sha256:{"b" * 64}
            steps:
              - uses: actions/checkout@{sha}
              - uses: acme/tool@v2
              - uses: acme/other@main
              - uses: ./.github/actions/local
              - run: echo ${{{{ secrets.DEPLOY_KEY }}}}
    """)
    result = repo.scan()
    posture = build_posture(result.analyses, result.findings)
    [wf] = posture.files
    assert wf.outsider_triggers == ["pull_request_target"]
    assert wf.permissions == "read-only"
    assert wf.write_jobs == ["build: pull-requests"]
    assert wf.self_hosted == ["build"]
    assert wf.secret_names == ["DEPLOY_KEY"]
    assert sum(wf.findings.values()) == len(result.findings)
    assert dict(posture.pinning()) == {"commit SHA": 1, "version tag": 1, "branch or other ref": 1, "local": 1,
                                       "image tag": 1, "image digest": 1}
    assert [d.reference for d in posture.unpinned_third_party] == ["acme/tool@v2", "acme/other@main", "node:22"]


# --- HTML --------------------------------------------------------------------------------------------------------

HOSTILE = """
    on: issues
    jobs:
      x:
        runs-on: ubuntu-latest
        steps:
          - name: "</pre><script>alert(1)</script><img src=x onerror=alert(2)>"
            run: echo "${{ github.event.issue.title }}" "<script>alert(3)</script>"
"""


def test_html_escapes_everything_from_the_scanned_files(repo):
    repo.workflow(HOSTILE, name="a&b'.yml")  # <, > and " can't be in Windows file names
    result = repo.scan()
    page = render_html(result, target="<i>target</i>", score=compute_score(result.findings))
    assert "<script" not in page.lower()
    assert "<img" not in page and "<i>target" not in page and "a&amp;b&#x27;.yml" in page
    assert "&lt;script&gt;alert(3)&lt;/script&gt;" in page
    assert 'http-equiv="Content-Security-Policy"' in page and "default-src 'none'" in page
    assert not re.search(r"""(?:src|href)=["']?(?:https?:)?//(?!github\.com)""", page)  # loads nothing


def test_html_shows_threat_path_findings_and_score(repo):
    repo.workflow(HOSTILE)
    result = repo.scan()
    page = render_html(result, target="demo", score=compute_score(result.findings),
                       generated=datetime(2026, 1, 2, 3, 4, tzinfo=timezone.utc))
    assert "2026-01-02 03:04 UTC" in page
    assert "Attacker input" in page and "github.event.issue.title" in page and "Reaches" in page
    assert 'id="score"' in page and "grade D" in page
    assert page.index("sev-critical") < page.index("sev-high")  # most severe first
    assert 'id="entry-points"' in page and ">issues<" in page


def test_html_without_findings_or_score(repo):
    repo.workflow("""
        on: push
        permissions: {}
        jobs:
          t:
            runs-on: ubuntu-latest
            steps:
              - run: make
    """)
    page = render_html(repo.scan(), target="clean")
    assert "No findings." in page and 'id="score"' not in page
    assert "No workflow here can be triggered by someone outside the repository." in page


# --- CLI ---------------------------------------------------------------------------------------------------------


def test_report_command_writes_html_and_never_fails_the_build(tmp_path, capsys):
    out = tmp_path / "report.html"
    assert cli.main(["report", str(LAB / "vulnerable-repo"), "-o", str(out)]) == 0
    page = out.read_text(encoding="utf-8")
    assert page.startswith("<!DOCTYPE html>") and "lab" in page and 'id="score"' in page
    err = capsys.readouterr().err
    assert "Score: 0/100, grade F" in err and f"Wrote {out}" in err


def test_report_without_score(tmp_path, capsys):
    out = tmp_path / "report.html"
    assert cli.main(["report", str(LAB / "fixed-repo"), "-o", str(out), "--no-score"]) == 0
    assert 'id="score"' not in out.read_text(encoding="utf-8")
    capsys.readouterr()


def test_scan_score_in_text_and_json(capsys):
    assert cli.main([str(LAB / "fixed-repo"), "--score", "--no-color"]) == 0
    assert "Score: 100/100, grade A." in capsys.readouterr().out
    cli.main([str(LAB / "vulnerable-repo"), "-f", "json", "--score", "--score-weights", "critical=1",
              "--fail-on", "none"])
    score = json.loads(capsys.readouterr().out)["score"]
    assert score["weights"]["critical"] == 1
    assert {d["rule_id"] for d in score["deductions"]} >= {"AA001", "AA002"}


def test_scan_html_format(capsys):
    assert cli.main([str(LAB / "fixed-repo"), "-f", "html"]) == 0
    assert capsys.readouterr().out.startswith("<!DOCTYPE html>")


def test_bad_score_weights_are_a_usage_error(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["report", "--score-weights", "critical=lots"])
    assert exc.value.code == 2
    assert "not a number" in capsys.readouterr().err


def test_score_counts_findings_hidden_by_the_baseline(repo, tmp_path, capsys):
    repo.workflow(HOSTILE)
    baseline = tmp_path / "base.json"
    cli.main([str(repo.root), "-f", "json", "-o", str(baseline), "--fail-on", "none"])
    capsys.readouterr()
    cli.main([str(repo.root), "--baseline", str(baseline), "--score", "--no-color"])
    out = capsys.readouterr().out
    assert "No new issues" in out and "grade D" in out
