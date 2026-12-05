"""Text, JSON and SARIF output."""

from __future__ import annotations

import hashlib
import json
import textwrap
from collections import Counter
from itertools import groupby
from pathlib import PurePosixPath, PureWindowsPath
from urllib.parse import quote

from . import PROJECT_URL, __version__
from .models import Finding, Severity
from .rules import RULES, Rule
from .scanner import ScanResult

_STYLES = {
    Severity.CRITICAL: "1;97;41",
    Severity.HIGH: "1;31",
    Severity.MEDIUM: "1;33",
    Severity.LOW: "1;36",
    Severity.INFO: "2",
}
SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "1.0",
}


def summary_line(result: ScanResult) -> str:
    if not result.files:
        return "No workflow or composite action files found."
    files = f"{len(result.files)} file{'s' if len(result.files) != 1 else ''}"
    suppressed = f" ({result.suppressed} suppressed inline)" if result.suppressed else ""
    if not result.findings:
        return f"No issues found in {files}{suppressed}."
    counts = Counter(f.severity for f in result.findings)
    parts = ", ".join(f"{counts[s]} {s.label}" for s in sorted(counts, reverse=True))
    affected = len({f.location.path for f in result.findings})
    total = len(result.findings)
    return f"Found {total} issue{'s' if total != 1 else ''} ({parts}) in {affected} of {files}{suppressed}."


def _snippet(finding: Finding, width: int) -> tuple[str, int]:
    """The source line without indentation (clipped to `width`) and the caret offset into it."""
    line = finding.snippet.expandtabs(4)
    stripped = line.lstrip()
    caret = max(0, finding.location.column - 1 - (len(line) - len(stripped)))
    if len(stripped) <= width:
        return stripped, min(caret, max(len(stripped) - 1, 0))
    start = max(0, min(caret - width // 3, len(stripped) - width))
    clipped = stripped[start : start + width]
    if start:
        clipped = "..." + clipped[3:]
    if start + width < len(stripped):
        clipped = clipped[:-3] + "..."
    return clipped, caret - start


def render_text(result: ScanResult, *, color: bool = False, width: int = 100) -> str:
    def paint(text: str, style: str) -> str:
        return f"\x1b[{style}m{text}\x1b[0m" if color else text

    indent = " " * 11
    body = max(40, width - len(indent))
    out: list[str] = []
    for path, group in groupby(result.findings, key=lambda f: f.location.path):
        out.append(paint(path, "1;4"))
        for finding in group:
            position = f"{finding.location.line}:{finding.location.column}"
            severity = paint(f"{finding.severity.label.upper():<8}", _STYLES[finding.severity])
            out.append(f"  {position:<8} {severity} {paint(finding.rule_id, '1')} {finding.rule_name}")
            out += [indent + line for line in textwrap.wrap(finding.message, body)]
            if finding.snippet.strip():
                number = f"{finding.location.line} | "
                code, caret = _snippet(finding, body - len(number))
                out.append(indent + paint(number, "2") + code)
                out.append(indent + " " * (len(number) + caret) + paint("^", _STYLES[finding.severity]))
            for detail in finding.details:
                wrapped = textwrap.wrap(detail, body, subsequent_indent="  ") or [detail]
                out += [indent + paint(line, "2") for line in wrapped]
            if finding.hint:
                wrapped = textwrap.wrap(f"fix: {finding.hint}", body, subsequent_indent="     ")
                out += [indent + paint(line, "32") for line in wrapped]
            out.append("")
    for error in result.errors:
        out.append(paint(f"warning: {error}", "33"))
    if result.errors:
        out.append("")
    out.append(summary_line(result))
    return "\n".join(out) + "\n"


def render_json(result: ScanResult) -> str:
    counts = Counter(f.severity.label for f in result.findings)
    document = {
        "tool": {"name": "actaudit", "version": __version__},
        "summary": {
            "files": len(result.files),
            "findings": len(result.findings),
            "suppressed": result.suppressed,
            "by_severity": {s.label: counts.get(s.label, 0) for s in sorted(Severity, reverse=True)},
        },
        "files": result.files,
        "errors": result.errors,
        "findings": [
            {
                "rule_id": f.rule_id,
                "rule_name": f.rule_name,
                "severity": f.severity.label,
                "path": f.location.path,
                "line": f.location.line,
                "column": f.location.column,
                "message": f.message,
                "details": f.details,
                "hint": f.hint,
                "snippet": f.snippet,
            }
            for f in result.findings
        ],
    }
    return json.dumps(document, indent=2) + "\n"


def rule_help_url(rule: Rule) -> str:
    return f"{PROJECT_URL}/blob/main/docs/rules.md#{rule.info.id.lower()}-{rule.info.name}"


def _artifact_uri(path: str) -> dict:
    if PureWindowsPath(path).is_absolute() or PurePosixPath(path).is_absolute():
        drive = PureWindowsPath(path)
        uri = drive.as_uri() if drive.drive else PurePosixPath(path).as_uri()
        return {"uri": uri}
    return {"uri": quote(path), "uriBaseId": "%SRCROOT%"}


def _fingerprint(finding: Finding) -> str:
    material = "\0".join((finding.rule_id, finding.location.path, finding.snippet.strip(), finding.message))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]


def render_sarif(result: ScanResult) -> str:
    index = {rule.info.id: i for i, rule in enumerate(RULES)}
    rules = [
        {
            "id": rule.info.id,
            "name": rule.info.name,
            "shortDescription": {"text": rule.info.title},
            "fullDescription": {"text": rule.info.summary},
            "help": {
                "text": f"{rule.info.description}\n\n{rule.info.remediation}",
                "markdown": f"{rule.info.description}\n\n**Fix**\n\n{rule.info.remediation}\n\n"
                            + "\n".join(f"- {ref}" for ref in rule.info.references),
            },
            "helpUri": rule_help_url(rule),
            "defaultConfiguration": {"level": SARIF_LEVEL[rule.info.default_severity]},
            "properties": {
                "tags": ["security", "github-actions", rule.info.name],
                "precision": "high",
                "security-severity": SECURITY_SEVERITY[rule.info.default_severity],
            },
        }
        for rule in RULES
    ]
    results = []
    for finding in result.findings:
        details = "".join(f"\n{d}" for d in finding.details)
        region = {"startLine": finding.location.line, "startColumn": finding.location.column}
        if finding.snippet:
            region["snippet"] = {"text": finding.snippet}
        results.append({
            "ruleId": finding.rule_id,
            "ruleIndex": index[finding.rule_id],
            "level": SARIF_LEVEL[finding.severity],
            "message": {"text": finding.message + details},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": _artifact_uri(finding.location.path),
                    "region": region,
                },
            }],
            "partialFingerprints": {"actaudit/v1": _fingerprint(finding)},
            "properties": {"severity": finding.severity.label},
        })
    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "actaudit",
                    "version": __version__,
                    "semanticVersion": __version__,
                    "informationUri": PROJECT_URL,
                    "rules": rules,
                },
            },
            "columnKind": "unicodeCodePoints",
            "results": results,
        }],
    }
    return json.dumps(document, indent=2) + "\n"


def render_rules_table() -> str:
    lines = []
    for rule in RULES:
        info = rule.info
        lines.append(f"{info.id}  {info.name:<24} {info.default_severity.label:<8} {info.title}")
    return "\n".join(lines) + "\n"


def render_rule(rule: Rule) -> str:
    info = rule.info
    refs = "\n".join(f"  - {ref}" for ref in info.references)
    return (
        f"{info.id} {info.name}: {info.title}\n"
        f"typical severity: {info.default_severity.label}\n\n"
        f"{info.summary}\n\n"
        f"{info.description}\n\nHow to fix\n----------\n{info.remediation}\n"
        + (f"\nReferences\n----------\n{refs}\n" if refs else "")
    )


def render_rules_markdown() -> str:
    out = [
        "# Rules",
        "",
        "<!-- Generated by `actaudit rules --markdown`; edit the rule definitions in src/actaudit/rules/. -->",
        "",
        "| ID | Name | Typical severity | Finds |",
        "|----|------|------------------|-------|",
    ]
    for rule in RULES:
        info = rule.info
        anchor = f"{info.id.lower()}-{info.name}"
        out.append(f"| [{info.id}](#{anchor}) | `{info.name}` | {info.default_severity.label} | {info.summary} |")
    for rule in RULES:
        info = rule.info
        out += ["", f"## {info.id} {info.name}", "", f"**{info.title}.** {info.summary}", "", info.description,
                "", "### How to fix", "", info.remediation]
        if info.references:
            out += ["", "### References", ""] + [f"- <{ref}>" for ref in info.references]
    return "\n".join(out) + "\n"
