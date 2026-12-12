"""End-to-end: the vulnerable lab trips every rule, and its fixed twin is clean."""

from __future__ import annotations

from collections import Counter

from actaudit.models import Severity
from actaudit.rules import RULES
from actaudit.scanner import scan

from .conftest import LAB


def _scan(name: str, minimum: Severity = Severity.INFO):
    root = LAB / name
    result = scan([root], display_base=root, min_severity=minimum)
    assert result.errors == []
    return result


def test_every_rule_fires_on_the_vulnerable_lab():
    result = _scan("vulnerable-repo")
    fired = {f.rule_id for f in result.findings}
    assert fired == {rule.info.id for rule in RULES if not rule.info.requires}  # the rest need the network


def test_vulnerable_lab_expected_findings():
    result = _scan("vulnerable-repo", Severity.LOW)
    found = Counter((f.location.path.split("/")[-1], f.rule_id, f.severity.label) for f in result.findings)
    assert found == Counter({
        ("action.yml", "AA001", "critical"): 1,
        ("ci.yml", "AA008", "medium"): 1,
        ("dependabot-automerge.yml", "AA011", "high"): 1,
        ("deploy-preview.yml", "AA001", "critical"): 1,
        ("deploy-preview.yml", "AA003", "high"): 1,
        ("deploy-preview.yml", "AA004", "high"): 1,
        ("deploy-preview.yml", "AA005", "high"): 1,
        ("issue-triage.yml", "AA001", "critical"): 3,
        ("issue-triage.yml", "AA006", "medium"): 1,
        ("pr-preview.yml", "AA001", "critical"): 1,
        ("pr-preview.yml", "AA002", "critical"): 1,
        ("pr-preview.yml", "AA014", "medium"): 1,  # `cache-mode: write` undoes the read-only default
        ("publish.yml", "AA014", "high"): 1,  # raised from medium: pr-preview.yml is the entry point
        ("publish.yml", "AA015", "low"): 1,
        ("release.yml", "AA001", "high"): 2,
        ("release.yml", "AA005", "high"): 2,
        ("release.yml", "AA006", "high"): 1,
        ("release.yml", "AA007", "high"): 1,
        ("release.yml", "AA007", "medium"): 1,
        ("release.yml", "AA009", "high"): 1,
        ("release.yml", "AA010", "high"): 1,
        ("reusable-lint.yml", "AA001", "medium"): 1,
    })


def test_fixed_lab_is_clean():
    result = _scan("fixed-repo", Severity.LOW)
    assert result.findings == []
    assert len(result.files) == 9
