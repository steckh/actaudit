"""Compare a scan with an earlier one: what is new, what was fixed, what changed severity.

A baseline is simply an earlier JSON report (`actaudit -f json -o baseline.json`). Findings are matched by their
fingerprint (rule, file, flagged code and subject), so they keep their identity when lines move.
"""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import Finding, Severity


class BaselineError(Exception):
    pass


@dataclass
class BaselineEntry:
    fingerprint: str
    rule_id: str
    severity: Severity
    path: str
    line: int
    message: str

    @classmethod
    def from_json(cls, item: dict[str, Any]) -> BaselineEntry:
        try:
            return cls(str(item["fingerprint"]), str(item["rule_id"]), Severity.parse(str(item["severity"])),
                       str(item.get("path", "")), int(item.get("line", 0)), str(item.get("message", "")))
        except (KeyError, ValueError, TypeError) as exc:
            raise BaselineError(f"malformed finding in baseline: {exc}") from None

    def to_json(self) -> dict[str, Any]:
        return {"fingerprint": self.fingerprint, "rule_id": self.rule_id, "severity": self.severity.label,
                "path": self.path, "line": self.line, "message": self.message}


@dataclass
class BaselineDiff:
    new: list[Finding] = field(default_factory=list)
    unchanged: list[Finding] = field(default_factory=list)
    changed: list[tuple[BaselineEntry, Finding]] = field(default_factory=list)  # severity differs
    resolved: list[BaselineEntry] = field(default_factory=list)

    @property
    def worse(self) -> list[Finding]:
        """Findings that need attention: new ones and ones whose severity went up."""
        return self.new + [f for old, f in self.changed if f.severity > old.severity]

    def to_json(self) -> dict[str, Any]:
        return {
            "new": len(self.new),
            "unchanged": len(self.unchanged),
            "severity_changed": [
                {"fingerprint": f.fingerprint, "from": old.severity.label, "to": f.severity.label,
                 "path": f.location.path, "line": f.location.line}
                for old, f in self.changed
            ],
            "resolved": [entry.to_json() for entry in self.resolved],
        }


def entries_from_report(document: Any) -> list[BaselineEntry]:
    if not isinstance(document, dict) or not isinstance(document.get("findings"), list):
        raise BaselineError("not an actaudit JSON report (expected a `findings` list)")
    items = document["findings"]
    if items and not all(isinstance(i, dict) and "fingerprint" in i for i in items):
        raise BaselineError("the report has no fingerprints; regenerate it with actaudit 0.2 or later")
    return [BaselineEntry.from_json(item) for item in items]


def load_baseline(path: Path) -> list[BaselineEntry]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise BaselineError(f"cannot read baseline {path}: {exc}") from None
    except json.JSONDecodeError as exc:
        raise BaselineError(f"baseline {path} is not valid JSON: {exc}") from None
    return entries_from_report(document)


def compare(findings: list[Finding], baseline: list[BaselineEntry]) -> BaselineDiff:
    """Match findings to baseline entries by fingerprint (as multisets) and set each finding's `status`."""
    pool: dict[str, list[BaselineEntry]] = defaultdict(list)
    for entry in baseline:
        pool[entry.fingerprint].append(entry)
    diff = BaselineDiff()
    for finding in findings:
        candidates = pool.get(finding.fingerprint)
        if not candidates:
            finding.status = "new"
            diff.new.append(finding)
            continue
        old = candidates.pop(0)
        if old.severity != finding.severity:
            finding.status = "severity-changed"
            diff.changed.append((old, finding))
        else:
            finding.status = "unchanged"
            diff.unchanged.append(finding)
    diff.resolved = [entry for entries in pool.values() for entry in entries]
    return diff


def compare_reports(old: list[BaselineEntry], new: list[BaselineEntry]) -> tuple[list[BaselineEntry],
                                                                                 list[BaselineEntry],
                                                                                 list[tuple[BaselineEntry,
                                                                                            BaselineEntry]]]:
    """(new, resolved, severity changed) between two saved reports, e.g. from two commits."""
    pool: dict[str, list[BaselineEntry]] = defaultdict(list)
    for entry in old:
        pool[entry.fingerprint].append(entry)
    added, changed = [], []
    for entry in new:
        candidates = pool.get(entry.fingerprint)
        if not candidates:
            added.append(entry)
            continue
        before = candidates.pop(0)
        if before.severity != entry.severity:
            changed.append((before, entry))
    resolved = [entry for entries in pool.values() for entry in entries]
    return added, resolved, changed
