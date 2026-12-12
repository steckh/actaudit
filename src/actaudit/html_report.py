"""A self-contained HTML report: posture overview, threat paths, findings and the score breakdown.

The page has no JavaScript and loads nothing: a Content-Security-Policy forbids scripts and remote resources, and
every value taken from the scanned files is HTML-escaped, so a hostile workflow can't inject anything into it.
"""

from __future__ import annotations

import html
import re
from collections import Counter
from datetime import datetime, timezone

from . import PROJECT_URL, __version__
from .models import Category, Finding, Severity
from .posture import PINNING_KINDS, Posture, build_posture, privileged
from .reporting import rule_help_url
from .rules import find_rule
from .scanner import ScanResult
from .score import Score, format_points

_SEVERITIES = sorted(Severity, reverse=True)
_CODE_SPAN = re.compile(r"`([^`]+)`")
_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"
_PIN_CLASS = {
    "commit SHA": "pin-good", "image digest": "pin-good", "local": "pin-local",
    "version tag": "pin-warn", "image tag": "pin-warn", "branch or other ref": "pin-bad",
}

_CSS = """
:root{--bg:#f6f6f3;--surface:#fff;--text:#1b1c1e;--muted:#60646c;--line:#e2e2dc;--code:#f1f1ec;
--critical:#a4161a;--high:#c2410c;--medium:#a16207;--low:#1d4ed8;--info:#6b7280;--good:#15803d;--local:#94a3b8;
--accent:#111827;color-scheme:light dark}
@media (prefers-color-scheme:dark){:root{--bg:#121316;--surface:#1a1c20;--text:#e7e7e4;--muted:#9a9ea6;
--line:#2c2f35;--code:#22252b;--critical:#f05252;--high:#fb923c;--medium:#facc15;--low:#60a5fa;--info:#9ca3af;
--good:#4ade80;--local:#64748b;--accent:#e7e7e4}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,
sans-serif}
main{max-width:1120px;margin:0 auto;padding:40px 28px 64px}
a{color:inherit;text-underline-offset:2px}
code,pre,.mono{font-family:ui-monospace,"SF Mono","Cascadia Code",Consolas,monospace;font-size:13px}
h1{font-size:28px;line-height:1.2;margin:4px 0 6px;word-break:break-word}
h2{font-size:19px;margin:0 0 4px}
h3{font-size:12px;letter-spacing:.06em;text-transform:uppercase;color:var(--muted);margin:18px 0 8px}
section{margin-top:44px}
.lede{color:var(--muted);margin:0 0 16px;max-width:72ch}
.eyebrow{font-size:12px;letter-spacing:.08em;text-transform:uppercase;color:var(--muted);margin:0}
.meta{color:var(--muted);margin:0}
header.top{display:flex;justify-content:space-between;align-items:flex-start;gap:24px;
border-bottom:1px solid var(--line);padding-bottom:24px}
.grade{min-width:132px;text-align:center;border:1px solid var(--line);border-radius:14px;
background:var(--surface);padding:12px 18px}
.grade .letter{display:block;font-size:44px;font-weight:700;line-height:1.1}
.grade .value{color:var(--muted);font-size:13px}
.grade-A .letter,.grade-B .letter{color:var(--good)}.grade-C .letter{color:var(--medium)}
.grade-D .letter{color:var(--high)}.grade-F .letter{color:var(--critical)}
nav.toc{display:flex;flex-wrap:wrap;gap:6px 18px;margin-top:16px;font-size:14px}
nav.toc a{color:var(--muted);text-decoration:none}nav.toc a:hover{color:var(--text)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px}
.card{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
.card .num{font-size:30px;font-weight:700;line-height:1.15}
.card .label{color:var(--muted);font-size:13px}
.sevrow{display:flex;gap:16px;flex-wrap:wrap;margin-top:6px}
.sevrow span{font-size:13px;color:var(--muted)}.sevrow b{font-size:18px;color:var(--text);margin-right:4px}
.bar{display:flex;height:10px;border-radius:5px;overflow:hidden;background:var(--line);margin:10px 0 6px}
.bar i{display:block;height:100%}
.legend{display:flex;flex-wrap:wrap;gap:4px 16px;font-size:13px;color:var(--muted)}
.legend span::before{content:"";display:inline-block;width:9px;height:9px;border-radius:2px;margin-right:6px;
background:var(--c)}
.s-critical{--c:var(--critical)}.s-high{--c:var(--high)}.s-medium{--c:var(--medium)}.s-low{--c:var(--low)}
.s-info{--c:var(--info)}.pin-good{--c:var(--good)}.pin-warn{--c:var(--medium)}.pin-bad{--c:var(--critical)}
.pin-local{--c:var(--local)}
.bar i{background:var(--c)}
table{width:100%;border-collapse:collapse;background:var(--surface);border:1px solid var(--line);
border-radius:12px;overflow:hidden;font-size:14px}
th,td{text-align:left;vertical-align:top;padding:9px 12px;border-bottom:1px solid var(--line)}
th{font-size:12px;letter-spacing:.04em;text-transform:uppercase;color:var(--muted);font-weight:600}
tr:last-child td{border-bottom:0}
td code{overflow-wrap:anywhere}
th.num,td.num{text-align:right;font-variant-numeric:tabular-nums}
.scroll{overflow-x:auto}
.tag{display:inline-block;font-size:12px;padding:1px 7px;border-radius:999px;border:1px solid var(--line);
margin:1px 4px 1px 0;white-space:nowrap}
.tag.hot{border-color:var(--critical);color:var(--critical)}
.pill{display:inline-block;font-size:11px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;
padding:2px 8px;border-radius:999px;color:#fff;background:var(--c)}
@media (prefers-color-scheme:dark){.pill{color:#111}}
.dim{color:var(--muted)}
.filters{display:flex;flex-wrap:wrap;gap:8px 16px;align-items:center;margin:0 0 14px;font-size:14px}
.filters label{display:inline-flex;align-items:center;gap:6px;cursor:pointer}
body:has(#show-critical:not(:checked)) .finding.sev-critical,
body:has(#show-high:not(:checked)) .finding.sev-high,
body:has(#show-medium:not(:checked)) .finding.sev-medium,
body:has(#show-low:not(:checked)) .finding.sev-low,
body:has(#show-info:not(:checked)) .finding.sev-info{display:none}
details.finding{background:var(--surface);border:1px solid var(--line);border-left:4px solid var(--c);
border-radius:10px;margin:0 0 10px}
details.finding>summary{cursor:pointer;list-style:none;padding:12px 16px;display:grid;
grid-template-columns:auto 1fr;gap:4px 12px;align-items:baseline}
details.finding>summary::-webkit-details-marker{display:none}
summary .what{font-weight:600}
summary .where{grid-column:2;font-size:13px;color:var(--muted)}
.fbody{padding:0 16px 16px 16px;border-top:1px solid var(--line)}
.fbody p{margin:12px 0 0;max-width:86ch}
ol.chain{list-style:none;margin:0;padding:0;display:flex;flex-wrap:wrap;align-items:stretch;gap:8px 0}
ol.chain li{display:flex;align-items:center}
ol.chain li:not(:last-child)::after{content:"\\2192";color:var(--muted);margin:0 8px;font-size:18px}
.node{border:1px solid var(--line);border-radius:8px;padding:6px 10px;background:var(--bg);max-width:340px}
.node small{display:block;font-size:10.5px;letter-spacing:.07em;text-transform:uppercase;color:var(--muted)}
.node code{word-break:break-word}
.node.source{border-color:var(--high)}.node.sink{border-color:var(--critical)}
.node.gain{border-style:dashed;border-color:var(--critical)}
pre.snippet{background:var(--code);border-radius:8px;padding:10px 12px;margin:14px 0 0;overflow-x:auto;
white-space:pre}
pre.snippet .ln{color:var(--muted);user-select:none;margin-right:14px}
ul.plain{margin:6px 0 0;padding-left:18px}
ul.plain li{margin:2px 0}
.fix{border-left:3px solid var(--good);padding-left:10px}
.fp{font-size:12px;color:var(--muted)}
.empty{background:var(--surface);border:1px dashed var(--line);border-radius:12px;padding:18px;color:var(--muted)}
footer{margin-top:56px;padding-top:18px;border-top:1px solid var(--line);color:var(--muted);font-size:13px}
@media print{body{background:#fff}.filters,nav.toc{display:none}details.finding{break-inside:avoid}}
@media (max-width:640px){header.top{flex-direction:column}main{padding:24px 16px}}
"""


def _e(value: object) -> str:
    return html.escape(str(value), quote=True)


def _inline(text: str) -> str:
    """Escape, then show `code` spans the way the messages mean them."""
    return _CODE_SPAN.sub(r"<code>\1</code>", _e(text))


def _plural(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def _sev_class(severity: Severity) -> str:
    return f"s-{severity.label}"


def _bar(parts: list[tuple[str, int, str]]) -> str:
    """A stacked bar plus legend; parts are (css class, count, label)."""
    total = sum(count for _, count, _ in parts) or 1
    bar = "".join(f'<i class="{cls}" style="width:{count * 100 / total:.3f}%" title="{_e(label)}: {count}"></i>'
                  for cls, count, label in parts if count)
    legend = "".join(f'<span class="{cls}">{_e(label)} <b>{count}</b></span>' for cls, count, label in parts if count)
    return f'<div class="bar">{bar}</div><div class="legend">{legend}</div>'


def _header(result: ScanResult, target: str, generated: datetime, score: Score | None) -> str:
    grade = ""
    if score is not None:
        grade = (f'<a class="grade grade-{score.grade}" href="#score" style="text-decoration:none">'
                 f'<span class="letter">{score.grade}</span><span class="value">{score.value} / 100</span></a>')
    sections = [("summary", "Summary"), ("entry-points", "Entry points"), ("workflows", "Files"),
                ("dependencies", "Dependencies"), ("findings", "Findings")]
    if score is not None:
        sections.append(("score", "Score"))
    if result.errors or result.notes:
        sections.append(("warnings", "Warnings"))
    nav = "".join(f'<a href="#{anchor}">{label}</a>' for anchor, label in sections)
    return (
        f'<header class="top"><div><p class="eyebrow">actaudit security report</p><h1>{_e(target)}</h1>'
        f'<p class="meta">{_plural(len(result.files), "file")} scanned &middot; '
        f'{_e(generated.strftime("%Y-%m-%d %H:%M UTC"))} &middot; actaudit {_e(__version__)}</p></div>'
        f'{grade}</header><nav class="toc">{nav}</nav>'
    )


def _summary(result: ScanResult, posture: Posture) -> str:
    counts = Counter(f.severity for f in result.findings)
    flows = sum(1 for f in result.findings if f.category in (Category.DATA_FLOW, Category.POTENTIAL_DATA_FLOW))
    sevrow = "".join(f'<span><b>{counts.get(s, 0)}</b>{s.label}</span>' for s in _SEVERITIES[:-1])
    pins = posture.pinning()
    remote = sum(pins.get(k, 0) for k in PINNING_KINDS if k != "local")
    pinned = pins.get("commit SHA", 0) + pins.get("image digest", 0)
    pinned_text = f"{pinned * 100 // remote}%" if remote else "&ndash;"
    extra = []
    if result.suppressed:
        extra.append(f"{_plural(result.suppressed, 'finding')} suppressed inline")
    if result.baseline is not None:
        diff = result.baseline
        extra.append(f"compared with a baseline: {len(diff.new)} new, {len(diff.changed)} changed severity, "
                     f"{len(diff.resolved)} resolved, {result.hidden_baselined} unchanged and not shown")
    note = f'<p class="lede" style="margin-top:12px">{_e("; ".join(extra).capitalize())}.</p>' if extra else ""
    return (
        '<section id="summary"><h2>Summary</h2><div class="cards">'
        f'<div class="card" style="grid-column:span 2"><div class="num">{len(result.findings)}</div>'
        f'<div class="label">findings</div><div class="sevrow">{sevrow}</div>'
        + _bar([(_sev_class(s), counts.get(s, 0), s.label) for s in _SEVERITIES]) + '</div>'
        f'<div class="card"><div class="num">{flows}</div><div class="label">attacker-controlled data flows '
        'traced from source to sink</div></div>'
        f'<div class="card"><div class="num">{len(posture.entry_points)}</div><div class="label">files that '
        'outsiders can trigger</div></div>'
        f'<div class="card"><div class="num">{pinned_text}</div><div class="label">of {remote} remote '
        'dependencies pinned to a commit or digest</div></div>'
        f'</div>{note}</section>'
    )


def _triggers(triggers: list[str], kind: str = "workflow") -> str:
    hot = set(privileged(triggers))
    tags = "".join(f'<span class="tag{" hot" if t in hot else ""}">{_e(t)}</span>' for t in triggers)
    return tags or f'<span class="dim">{"used as a step" if kind == "action" else "none"}</span>'


def _secret_names(names: list[str], everything: bool) -> str:
    if everything:
        return "<strong>all secrets</strong>"
    if not names:
        return '<span class="dim">none</span>'
    shown = ", ".join(f"<code>{_e(n)}</code>" for n in names[:5])
    return shown + (f' <span class="dim">+{len(names) - 5}</span>' if len(names) > 5 else "")


def _findings_cell(counts: Counter) -> str:
    cells = [f'<span class="pill {_sev_class(s)}">{counts[s]} {s.label}</span>' for s in _SEVERITIES if counts.get(s)]
    return " ".join(cells) or '<span class="dim">none</span>'


def _entry_points(posture: Posture) -> str:
    rows = []
    # the ones that run with secrets first, then by their worst finding
    ranked = sorted(posture.entry_points,
                    key=lambda f: (not privileged(f.outsider_triggers), -int(f.worst or -1), f.path))
    for f in ranked:
        hot = privileged(f.outsider_triggers)
        risk = ("runs with secrets and a token that can write, even when an outsider triggers it" if hot else
                "runs from forks with a read-only token and no secrets")
        rows.append(f'<tr><td class="mono">{_e(f.path)}</td><td>{_triggers(f.outsider_triggers)}</td>'
                    f'<td>{_e(risk)}</td><td>{_findings_cell(f.findings)}</td></tr>')
    body = (f'<div class="scroll"><table><thead><tr><th>File</th><th>Outsider triggers</th><th>What it runs with</th>'
            f'<th>Findings</th></tr></thead><tbody>{"".join(rows)}</tbody></table></div>') if rows else \
        '<div class="empty">No workflow here can be triggered by someone outside the repository.</div>'
    return ('<section id="entry-points"><h2>Entry points</h2><p class="lede">Workflows that run when someone outside '
            'the repository opens a pull request, comments, files an issue or edits the wiki. These are where an '
            f'attack starts; triggers in red run with secrets.</p>{body}</section>')


def _files(posture: Posture) -> str:
    rows = []
    for f in posture.files:
        writes = "<br>".join(f"<code>{_e(w)}</code>" for w in f.write_jobs) or '<span class="dim">none</span>'
        runners = ", ".join(f"<code>{_e(j)}</code>" for j in f.self_hosted) or '<span class="dim">GitHub-hosted</span>'
        kind = "" if f.kind == "workflow" else ' <span class="tag">action</span>'
        rows.append(
            f'<tr><td class="mono">{_e(f.path)}{kind}</td><td>{_triggers(f.triggers, f.kind)}</td>'
            f'<td>{_e(f.permissions)}</td><td>{writes}</td><td>{runners}</td>'
            f'<td>{_secret_names(f.secret_names, f.all_secrets)}</td><td>{_findings_cell(f.findings)}</td></tr>')
    return ('<section id="workflows"><h2>Files</h2><p class="lede">Every workflow and composite action scanned, with '
            'what code running in it could reach.</p><div class="scroll"><table><thead><tr><th>File</th>'
            '<th>Triggers</th><th>Workflow permissions</th><th>Jobs that can write</th><th>Self-hosted runners</th>'
            f'<th>Secrets</th><th>Findings</th></tr></thead><tbody>{"".join(rows)}</tbody></table></div></section>')


def _dependencies(posture: Posture) -> str:
    pins = posture.pinning()
    if not posture.dependencies:
        return ('<section id="dependencies"><h2>Dependencies</h2><div class="empty">No actions, reusable workflows '
                'or container images are used.</div></section>')
    bar = _bar([(_PIN_CLASS[k], pins.get(k, 0), k) for k in PINNING_KINDS])
    unpinned = posture.unpinned_third_party
    listing = ""
    if unpinned:
        rows = "".join(f'<tr><td class="mono">{_e(d.reference)}</td><td>{_e(d.kind)}</td>'
                       f'<td class="mono">{_e(d.where)}</td></tr>' for d in unpinned[:40])
        more = f'<p class="dim">and {len(unpinned) - 40} more</p>' if len(unpinned) > 40 else ""
        listing = ('<h3>Third-party references that can change under you</h3><div class="scroll"><table><thead><tr>'
                   f'<th>Reference</th><th>Pinned to</th><th>Used at</th></tr></thead><tbody>{rows}</tbody></table>'
                   f'</div>{more}')
    return ('<section id="dependencies"><h2>Dependencies</h2><p class="lede">How the actions, reusable workflows '
            'and container images are pinned. A tag or branch can be moved to new code by its owner, or by anyone '
            f'who compromises them; a commit SHA or image digest cannot.</p>{bar}{listing}</section>')


def _chain(finding: Finding) -> str:
    if not finding.flow and not finding.impact:
        return ""
    nodes = []
    last = len(finding.flow) - 1
    for index, step in enumerate(finding.flow):
        role, label = ("source", "Attacker input") if index == 0 else \
            ("sink", "Reaches") if index == last else ("", "Through")
        nodes.append(f'<li><div class="node {role}"><small>{label}</small><code>{_e(step)}</code></div></li>')
    if finding.impact:
        gain = finding.impact[0]
        more = f" (+{len(finding.impact) - 1} more below)" if len(finding.impact) > 1 else ""
        nodes.append(f'<li><div class="node gain"><small>Attacker gains</small>{_e(gain)}{_e(more)}</div></li>')
    return f'<h3>Threat path</h3><ol class="chain">{"".join(nodes)}</ol>'


def _finding(finding: Finding, index: int) -> str:
    sev = finding.severity
    title, _, rest = finding.message.partition(". ")
    tags = [finding.category.label, f"{finding.confidence.label} confidence"]
    if finding.status:
        tags.append(finding.status)
    rule = find_rule(finding.rule_id)
    parts = [f'<p>{_inline(rest)}</p>' if rest else "", _chain(finding)]
    if finding.snippet:
        parts.append(f'<pre class="snippet"><span class="ln">{finding.location.line}</span>'
                     f'{_e(finding.snippet.strip())}</pre>')
    if finding.impact:
        parts.append('<h3>Impact</h3><ul class="plain">'
                     + "".join(f"<li>{_e(i)}</li>" for i in finding.impact) + "</ul>")
    if finding.details:
        parts.append('<h3>Details</h3><ul class="plain">'
                     + "".join(f"<li><code>{_e(d)}</code></li>" for d in finding.details) + "</ul>")
    if finding.confidence_reason:
        parts.append(f'<p class="dim">{_e(finding.confidence.label.capitalize())} confidence: '
                     f'{_inline(finding.confidence_reason)}.</p>')
    if finding.hint or rule:
        docs = f' <a href="{_e(rule_help_url(rule))}">Rule documentation</a>' if rule else ""
        parts.append(f'<p class="fix"><strong>Fix:</strong> {_inline(finding.hint)}{docs}</p>')
    parts.append(f'<p class="fp mono">fingerprint {_e(finding.fingerprint)}</p>')
    opened = " open" if sev >= Severity.HIGH else ""
    return (
        f'<details class="finding sev-{sev.label} {_sev_class(sev)}" id="finding-{index}"{opened}>'
        f'<summary><span class="pill {_sev_class(sev)}">{sev.label}</span><span class="what">{_inline(title)}'
        f'{"." if rest else ""}</span><span class="where"><span class="mono">{_e(finding.location.path)}:'
        f'{finding.location.line}</span> &middot; {_e(finding.rule_id)} {_e(finding.rule_name)} &middot; '
        f'{_e(" · ".join(tags))}</span></summary><div class="fbody">{"".join(parts)}</div></details>'
    )


def _findings(result: ScanResult) -> str:
    if not result.findings:
        text = "No new findings." if result.baseline is not None else "No findings."
        return f'<section id="findings"><h2>Findings</h2><div class="empty">{text}</div></section>'
    present = {f.severity for f in result.findings}
    filters = "".join(
        f'<label><input type="checkbox" id="show-{s.label}" checked> <span class="pill {_sev_class(s)}">'
        f'{s.label}</span></label>' for s in _SEVERITIES if s in present)
    ordered = sorted(result.findings, key=lambda f: (-f.severity, f.sort_key()))
    cards = "".join(_finding(f, i) for i, f in enumerate(ordered, 1))
    return ('<section id="findings"><h2>Findings</h2><p class="lede">Most severe first. High and critical findings '
            'are expanded. Each data-flow finding shows its threat path: where the attacker\'s input enters, every '
            f'hop it takes, and where it runs.</p><div class="filters"><span class="dim">Show:</span>{filters}</div>'
            f'{cards}</section>')


def _score(score: Score) -> str:
    rows = []
    for line in score.lines:
        capped = f' <span class="dim">(capped from {format_points(line.uncapped)})</span>' if line.capped else ""
        rows.append(f'<tr><td><code>{_e(line.rule_id)}</code> {_e(line.rule_name)}</td>'
                    f'<td class="num">{line.findings}</td>'
                    f'<td class="num">&minus;{format_points(line.points)}{capped}</td></tr>')
    rows = "".join(rows)
    table = (f'<div class="scroll"><table><thead><tr><th>Rule</th><th class="num">Findings</th>'
             f'<th class="num">Points</th></tr></thead><tbody>{rows}</tbody></table></div>') if rows else \
        '<div class="empty">Nothing was deducted.</div>'
    rules = "".join(f"<li>{_e(line)}</li>" for line in score.explain())
    return (f'<section id="score"><h2>Score: {score.value} / 100, grade {score.grade}</h2><p class="lede">A '
            'summary for tracking progress, computed only from the findings in this report, so every lost point '
            'traces back to one. It is not a measure of overall security: it counts only what actaudit can '
            f'detect.</p>{table}<h3>How it is computed</h3><ul class="plain">{rules}</ul></section>')


def _warnings(result: ScanResult) -> str:
    if not (result.errors or result.notes):
        return ""
    items = "".join(f"<li>{_e(w)}</li>" for w in [*result.errors, *result.notes])
    return (f'<section id="warnings"><h2>Warnings</h2><p class="lede">Files or dependencies that could not be fully '
            f'analyzed; findings in them may be missing.</p><ul class="plain">{items}</ul></section>')


def render_html(result: ScanResult, *, target: str = "", score: Score | None = None,
                generated: datetime | None = None) -> str:
    generated = generated or datetime.now(timezone.utc)
    posture = build_posture(result.analyses, result.findings)
    target = target or "workflow scan"
    body = "".join([
        _header(result, target, generated, score),
        _summary(result, posture),
        _entry_points(posture),
        _files(posture),
        _dependencies(posture),
        _findings(result),
        _score(score) if score is not None else "",
        _warnings(result),
        f'<footer>Generated by <a href="{_e(PROJECT_URL)}">actaudit</a> {_e(__version__)}. Static analysis only: '
        'no workflow was run and nothing was sent anywhere. Findings describe what the workflow files allow; see '
        f'<a href="{_e(PROJECT_URL)}/blob/main/docs/limitations.md">limitations</a> for what is out of reach.'
        '</footer>',
    ])
    return (
        '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f'<meta http-equiv="Content-Security-Policy" content="{_CSP}">'
        '<meta name="referrer" content="no-referrer">'
        f'<title>actaudit report: {_e(target)}</title><style>{_CSS}</style></head>'
        f'<body><main>{body}</main></body></html>\n'
    )
