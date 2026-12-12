"""Text, JSON and SARIF output."""

from __future__ import annotations

import json
import re
import textwrap
from collections import Counter
from dataclasses import replace
from itertools import groupby
from pathlib import PurePosixPath, PureWindowsPath
from urllib.parse import quote

from . import PROJECT_URL, __version__
from .models import Confidence, Finding, Severity
from .rules import ALL_RULES, Rule
from .scanner import ScanResult
from .score import Score, format_points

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


_SARIF_BASELINE = {"new": "new", "unchanged": "unchanged", "severity-changed": "updated"}


def _files(result: ScanResult) -> str:
    total = result.scanned
    if result.files and result.code_files:
        workflows = len(result.files)
        return (f"{total} files ({workflows} workflow{'s' if workflows != 1 else ''} or action"
                f"{'s' if workflows != 1 else ''}, {len(result.code_files)} other)")
    return f"{total} file{'s' if total != 1 else ''}"


def summary_line(result: ScanResult) -> str:
    if not result.scanned:
        return "No files to check found."
    files = _files(result)
    suppressed = f" ({result.suppressed} suppressed inline)" if result.suppressed else ""
    baseline = ""
    if result.baseline is not None:
        diff = result.baseline
        notes = [f"{len(diff.new)} new"]
        if diff.changed:
            notes.append(f"{len(diff.changed)} changed severity")
        if result.hidden_baselined:
            notes.append(f"{result.hidden_baselined} unchanged and hidden")
        notes.append(f"{len(diff.resolved)} resolved")
        baseline = " Compared with the baseline: " + ", ".join(notes) + "."
    if not result.findings:
        found = "No new issues" if result.baseline is not None else "No issues found"
        return f"{found} in {files}{suppressed}.{baseline}"
    counts = Counter(f.severity for f in result.findings)
    parts = ", ".join(f"{counts[s]} {s.label}" for s in sorted(counts, reverse=True))
    affected = len({f.location.path for f in result.findings})
    total = len(result.findings)
    return (f"Found {total} issue{'s' if total != 1 else ''} ({parts}) in {affected} of {files}{suppressed}."
            f"{baseline}")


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


def threat_path_lines(finding: Finding, width: int = 100) -> list[str]:
    """The attack path, one hop per line: source, intermediate values, and the sink it ends in."""
    if len(finding.flow) < 2:
        return []
    lines = []
    last = len(finding.flow) - 1
    for i, hop in enumerate(finding.flow):
        if i == 0:
            prefix = "path: "
        elif i == last:
            prefix = "   => "
        else:
            prefix = "   -> "
        lines += textwrap.wrap(prefix + hop, width, subsequent_indent=" " * 9) or [prefix + hop]
    return lines


# Control characters (terminal escape sequences) and bidirectional overrides ("Trojan Source") from scanned files
# are shown escaped, so a hostile workflow can't rewrite the terminal or disguise what a line says.
_UNPRINTABLE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f؜‎‏‪-‮⁦-⁩]")


def printable(text: str) -> str:
    return _UNPRINTABLE.sub(lambda m: f"\\u{ord(m.group()):04x}" if ord(m.group()) > 0xFF
                            else f"\\x{ord(m.group()):02x}", text)


def _printable_finding(finding: Finding) -> Finding:
    return replace(
        finding,
        location=replace(finding.location, path=printable(finding.location.path)),
        message=printable(finding.message),
        snippet=printable(finding.snippet),
        details=[printable(d) for d in finding.details],
        flow=[printable(f) for f in finding.flow],
        impact=[printable(i) for i in finding.impact],
        confidence_reason=printable(finding.confidence_reason),
    )


def render_compact(result: ScanResult, *, color: bool = False) -> str:
    """One line per finding, `path:line:col: severity RULE name: message`: for editors, grep and quick reads."""
    def paint(text: str, style: str) -> str:
        return f"\x1b[{style}m{text}\x1b[0m" if color else text

    out = []
    for finding in map(_printable_finding, result.findings):
        where = f"{finding.location.path}:{finding.location.line}:{finding.location.column}"
        severity = paint(finding.severity.label, _STYLES[finding.severity])
        first = re.split(r"(?<=[.!?])\s", finding.message, maxsplit=1)[0]
        out.append(f"{where}: {severity} {finding.rule_id} {finding.rule_name}: {first}")
    for error in [*result.errors, *result.notes]:
        out.append(paint(f"warning: {printable(error)}", "33"))
    out.append(summary_line(result))
    return "\n".join(out) + "\n"


def next_steps(result: ScanResult) -> list[str]:
    """A few pointers after a text report: what to read, what can be fixed for you, how to quiet what's reviewed."""
    if not result.scanned:
        if result.errors:
            return []
        return ["actaudit looks for workflows in .github/workflows/, action.yml files and source code. Run it in a "
                "repository, or pass a path: `actaudit path/to/repo`, or `actaudit --repo owner/name`."]
    if not result.findings:
        return []
    by_rule = Counter(f.rule_id for f in result.findings)
    worst = sorted(by_rule, key=lambda r: (-max(f.severity for f in result.findings if f.rule_id == r), -by_rule[r]))
    steps = [f"Read about a rule and how to fix it: `actaudit explain {worst[0]}`"]
    if len(by_rule) > 1:
        tally = ", ".join(f"{rule} x{by_rule[rule]}" for rule in worst[:5])
        steps[0] += f" (found here: {tally}{', ...' if len(worst) > 5 else ''})"
    if "AA001" in by_rule:
        steps.append("Move template injections into `env:` automatically: `actaudit fix` shows the diff, "
                     "`actaudit fix --write` applies it.")
    if result.baseline is None and len(result.findings) >= 10:
        steps.append("Adopting actaudit on an existing repository? Record today's findings with `actaudit -f json "
                     "-o baseline.json --fail-on none`, then fail only on new ones with `--baseline baseline.json`.")
    else:
        steps.append("Reviewed a finding and it's fine? Put `# actaudit: ignore[RULE]` on its line.")
    return steps


def render_text(result: ScanResult, *, color: bool = False, width: int = 100, score: Score | None = None,
                hints: bool = False) -> str:
    def paint(text: str, style: str) -> str:
        return f"\x1b[{style}m{text}\x1b[0m" if color else text

    indent = " " * 11
    body = max(40, width - len(indent))
    out: list[str] = []
    findings = [_printable_finding(f) for f in result.findings]
    for path, group in groupby(findings, key=lambda f: f.location.path):
        out.append(paint(path, "1;4"))
        for finding in group:
            position = f"{finding.location.line}:{finding.location.column}"
            severity = paint(f"{finding.severity.label.upper():<8}", _STYLES[finding.severity])
            status = paint(" NEW", "1;35") if finding.status == "new" else ""
            tags = paint(f"  [{finding.category.label}, {finding.confidence.label} confidence]", "2")
            out.append(f"  {position:<8} {severity} {paint(finding.rule_id, '1')} {finding.rule_name}{status}{tags}")
            out += [indent + line for line in textwrap.wrap(finding.message, body)]
            if finding.snippet.strip():
                number = f"{finding.location.line} | "
                code, caret = _snippet(finding, body - len(number))
                out.append(indent + paint(number, "2") + code)
                out.append(indent + " " * (len(number) + caret) + paint("^", _STYLES[finding.severity]))
            for detail in finding.details:
                wrapped = textwrap.wrap(detail, body, subsequent_indent="  ") or [detail]
                out += [indent + paint(line, "2") for line in wrapped]
            out += [indent + paint(line, "2") for line in threat_path_lines(finding, body)]
            for item in finding.impact:
                wrapped = textwrap.wrap(f"impact: {item}", body, subsequent_indent="        ")
                out += [indent + paint(line, "2") for line in wrapped]
            if finding.confidence is not Confidence.HIGH and finding.confidence_reason:
                wrapped = textwrap.wrap(f"confidence {finding.confidence.label}: {finding.confidence_reason}", body,
                                        subsequent_indent="  ")
                out += [indent + paint(line, "2") for line in wrapped]
            if finding.hint:
                wrapped = textwrap.wrap(f"fix: {finding.hint}", body, subsequent_indent="     ")
                out += [indent + paint(line, "32") for line in wrapped]
            out.append("")
    for error in [*result.errors, *result.notes]:
        out.append(paint(f"warning: {printable(error)}", "33"))
    if result.errors or result.notes:
        out.append("")
    out.append(summary_line(result))
    if score is not None:
        out.append(score_line(score))
    if hints:
        steps = next_steps(result)
        if steps:
            out.append("")
        for step in steps:  # `commands` stay on one line, so they can be copied
            glued = re.sub(r"`[^`]*`", lambda m: m.group().replace(" ", "\0"), step)
            wrapped = [line.replace("\0", " ") for line in textwrap.wrap(glued, width - 2, subsequent_indent="  ",
                                                                          break_on_hyphens=False)] or [step]
            out += [paint(("> " if i == 0 else "") + line, "2") for i, line in enumerate(wrapped)]
    return "\n".join(out) + "\n"


def score_line(score: Score) -> str:
    worst = ", ".join(f"{line.rule_id} -{format_points(line.points)}" for line in score.lines[:3])
    capped = " (capped at D by a critical finding)" if score.capped_by_critical else ""
    largest = f" Largest deductions: {worst}." if worst else ""
    return f"Score: {score.value}/100, grade {score.grade}{capped}.{largest}"


def render_json(result: ScanResult, *, score: Score | None = None) -> str:
    counts = Counter(f.severity.label for f in result.findings)
    document = {
        "tool": {"name": "actaudit", "version": __version__},
        "summary": {
            "files": result.scanned,
            "workflow_files": len(result.files),
            "code_files": len(result.code_files),
            "findings": len(result.findings),
            "suppressed": result.suppressed,
            "by_severity": {s.label: counts.get(s.label, 0) for s in sorted(Severity, reverse=True)},
        },
        "files": [*result.files, *result.code_files],
        "errors": result.errors,
        "notes": result.notes,
        "findings": [
            {
                "rule_id": f.rule_id,
                "rule_name": f.rule_name,
                "severity": f.severity.label,
                "path": f.location.path,
                "line": f.location.line,
                "column": f.location.column,
                "message": f.message,
                "category": f.category.label,
                "confidence": f.confidence.label,
                "confidence_reason": f.confidence_reason,
                "flow": f.flow,
                "impact": f.impact,
                "details": f.details,
                "hint": f.hint,
                "snippet": f.snippet,
                "fingerprint": f.fingerprint,
                **({"status": f.status} if f.status else {}),
            }
            for f in result.findings
        ],
    }
    if result.baseline is not None:
        document["baseline"] = result.baseline.to_json()
    if score is not None:
        document["score"] = score.to_json()
    return json.dumps(document, indent=2) + "\n"


def rule_help_url(rule: Rule) -> str:
    return f"{PROJECT_URL}/blob/main/docs/rules.md#{rule.info.id.lower()}-{rule.info.name}"


def _artifact_uri(path: str) -> dict:
    if PureWindowsPath(path).is_absolute() or PurePosixPath(path).is_absolute():
        drive = PureWindowsPath(path)
        uri = drive.as_uri() if drive.drive else PurePosixPath(path).as_uri()
        return {"uri": uri}
    return {"uri": quote(path), "uriBaseId": "%SRCROOT%"}


_ANNOTATION_LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning",
                     Severity.LOW: "notice", Severity.INFO: "notice"}


def _command_data(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _command_property(text: str) -> str:
    return _command_data(text).replace(":", "%3A").replace(",", "%2C")


def render_github(result: ScanResult) -> str:
    """GitHub Actions workflow commands: each finding becomes an annotation on its line in the pull request.

    Works on any repository, private ones included, without code scanning. Text from scanned files is escaped
    (control characters, then `%`, CR and LF), so a crafted workflow can't start a workflow command of its own.
    """
    lines = []
    for f in result.findings:  # already in file and line order
        f = _printable_finding(f)
        title = f"actaudit {f.rule_id} {f.rule_name} ({f.severity.label}, {f.confidence.label} confidence)"
        message = f.message + (f" Fix: {f.hint}" if f.hint else "")
        props = (f"file={_command_property(f.location.path)},line={f.location.line},col={f.location.column},"
                 f"title={_command_property(title)}")
        lines.append(f"::{_ANNOTATION_LEVEL[f.severity]} {props}::{_command_data(message)}")
    for problem in [*result.errors, *result.notes]:
        lines.append(f"::warning title=actaudit::{_command_data(printable(problem))}")
    lines.append(summary_line(result))
    return "\n".join(lines) + "\n"


def render_sarif(result: ScanResult) -> str:
    index = {rule.info.id: i for i, rule in enumerate(ALL_RULES)}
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
                "tags": ["security", "code" if rule.info.id >= "AA100" else "github-actions", rule.info.name],
                "precision": "high",
                "security-severity": SECURITY_SEVERITY[rule.info.default_severity],
            },
        }
        for rule in ALL_RULES
    ]
    results = []
    for finding in result.findings:
        path = "\n".join(threat_path_lines(finding, 10_000))
        impact = "".join(f"\nimpact: {item}" for item in finding.impact)
        details = "".join(f"\n{d}" for d in finding.details) + (f"\n{path}" if path else "") + impact
        region ={"startLine": finding.location.line, "startColumn": finding.location.column}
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
            "partialFingerprints": {"actaudit/v2": finding.fingerprint},
            "properties": {
                "severity": finding.severity.label,
                "category": finding.category.label,
                "confidence": finding.confidence.label,
            },
            **({"baselineState": _SARIF_BASELINE[finding.status]} if finding.status else {}),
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
    width = max(len(rule.info.name) for rule in ALL_RULES)
    for rule in ALL_RULES:
        info = rule.info
        lines.append(f"{info.id}  {info.name:<{width}}  {info.default_severity.label:<8} {info.title}")
    return "\n".join(lines) + "\n"


def _wrap_prose(text: str, width: int | None) -> str:
    """Wrap paragraphs and `*` lists to `width`; code blocks (```) are kept as they are."""
    if width is None:
        return text
    out, code = [], False
    for line in text.split("\n"):
        if line.startswith("```"):
            code = not code
            out.append(line)
        elif code or not line.strip():
            out.append(line)
        else:
            bullet = re.match(r"([*-] )", line)
            indent = "  " if bullet else ""
            out += textwrap.wrap(line, width, subsequent_indent=indent, break_on_hyphens=False) or [line]
    return "\n".join(out)


def render_rule(rule: Rule, width: int | None = None) -> str:
    info = rule.info
    refs = "\n".join(f"  - {ref}" for ref in info.references)
    return (
        f"{info.id} {info.name}: {info.title}\n"
        f"typical severity: {info.default_severity.label}\n\n"
        f"{_wrap_prose(info.summary, width)}\n\n"
        f"{_wrap_prose(info.description, width)}\n\nHow to fix\n----------\n{_wrap_prose(info.remediation, width)}\n"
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
    for rule in ALL_RULES:
        info = rule.info
        anchor = f"{info.id.lower()}-{info.name}"
        out.append(f"| [{info.id}](#{anchor}) | `{info.name}` | {info.default_severity.label} | {info.summary} |")
    for rule in ALL_RULES:
        info = rule.info
        out += ["", f"## {info.id} {info.name}", "", f"**{info.title}.** {info.summary}", "", info.description,
                "", "### How to fix", "", info.remediation]
        if info.references:
            out += ["", "### References", ""] + [f"- <{ref}>" for ref in info.references]
    return "\n".join(out) + "\n"
