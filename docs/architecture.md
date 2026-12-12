# Architecture

actaudit is a pipeline: load YAML with positions, build typed views of workflows, run a taint analysis to a fixed
point across files, apply rules to the analysis, then filter, correlate and report. Nothing in a scanned file is
ever executed, and the network is only used when a flag asks for it.

```mermaid
flowchart LR
    subgraph Load
        D[discover files] --> Y[yamlio: YAML + line/column]
        Y --> W[workflow: jobs, steps, uses refs]
    end
    R[resolve: third-party actions and reusable workflows<br/>--resolve-remote, optional] -.-> A
    W --> A[analysis: scopes, taint, cross-file fixed point]
    A --> RU[rules AA001-AA015]
    RU --> S[scanner: suppressions, dedupe, correlation, baseline]
    S --> O[reporting: text / JSON / SARIF]
    S --> H[html_report + posture + score]
    S --> F[fix: rewrite AA001 to env:]
```

## Modules

| Module | Responsibility |
|--------|----------------|
| `yamlio.py` | Loads YAML in round-trip mode, keeping the line and column of every key and value, and classifies files as workflows or composite actions. YAML 1.2 keeps `on:` a string, not `True`. |
| `credentials.py` | Recognises hardcoded credentials (for AA010) and masks them in every line actaudit quotes from a scanned file (`Document.quote`), so reports, logs and SARIF uploads never repeat one in full. |
| `guards.py` | Decides who can reach a job or step. It evaluates `if:` conditions with three-valued logic (true, false, unknown) in two worlds, an outsider acting alone and a maintainer acting on an outsider's pull request, once per event that can trigger the workflow. It adds the implied `success()`, follows `needs:` chains (including jobs that only run when a permission check passes), recognises guard steps that fail the job for forks or for users without write access, and inherits gates from every caller of a reusable workflow or composite action. The result is a `Gate`: same-repository only (outsiders never get in), maintainer (an outsider can't start it alone), or none. |
| `jscontext.py` | Finds where each `${{ }}` sits in a JavaScript snippet (code, string, template literal, comment), so a JSON value used as code is recognised as inert. |
| `workflow.py` | Typed views: `Job`, `Step`, `UsesRef` (local, docker or remote, with owner, repo, path and ref), triggers, declared inputs. |
| `expressions.py` | Finds `${{ }}` in text (respecting `}}` inside string literals), tokenizes and parses expressions with a Pratt parser, and evaluates their taint over the syntax tree. |
| `taint.py` | The catalog of attacker-controlled contexts (`github.event.issue.title`, `github.head_ref`, ...), which events fill each one, and how a set of triggers turns a taint into a severity and confidence. |
| `analysis.py` | Per-step scopes: `env` at three levels, `$GITHUB_ENV`, step outputs, job outputs and `needs`, matrices, inputs. Runs all files to a fixed point so taint crosses into and back out of reusable workflows and composite actions. |
| `impact.py` | What code execution in a job is worth: effective `GITHUB_TOKEN` permissions, referenced secrets, `id-token: write`. |
| `rules/` | One module per rule. A rule receives an `Analysis` and yields `Finding`s; it never re-parses anything. |
| `resolve.py` / `remote.py` | Optional, read-only download of third-party `action.yml` files and reusable workflows, with a cache, ref validation and limits; tag verification for `@sha # vX` comments. |
| `scanner.py` | Discovery, running rules, re-homing findings from third-party files to your `uses:` line, inline suppressions, deduplication, cross-file correlation and baseline comparison. |
| `reporting.py` | Text (with threat paths and next-step hints), compact, JSON, SARIF 2.1.0 and GitHub annotation output, and the Markdown rule reference. |
| `init.py` | `actaudit init`: a commented starter config with suggestions from a scan, and an optional CI workflow. |
| `posture.py`, `score.py`, `html_report.py` | The HTML report: entry points, permissions, runners, secrets and pinning; the optional score; threat-path diagrams. |
| `baseline.py` | Fingerprint-based comparison with an earlier JSON report (`--baseline`, `compare`). |
| `fix.py` | `actaudit fix`: shell-aware rewriting of AA001 findings, with verification. |
| `benchmark.py` | Scores the analyzer against the annotated fixture corpus in `tests/fixtures/`. |
| `banner.py` | `actaudit banner`: the eye as terminal pixel art (24-bit colour, two pixels per cell), an ASCII fallback, and the animated SVG at the top of the README. |
| `config.py` | Finds and validates `.github/actaudit.yml`, and turns it into scan settings and per-file suppressions. |
| `code/sources.py` | Code scanning: finds source files (skipping vendored, generated, binary and oversized ones), tells their language by extension or shebang, and `SourceFile`, which quotes lines with secrets masked like `Document` does. |
| `code/secrets.py` | AA101: token formats (the workflow ones plus Stripe, Google, GitLab, OpenAI, Anthropic, Slack and Discord webhooks, and more), private-key blocks, passwords in URLs, and literal values of secret-named settings in any syntax, with placeholder filtering. |
| `code/python.py` | A taint analysis over Python's `ast`: per-function scopes with pessimistic merges at branches, sources (request objects and route parameters, `sys.argv`, `input()`, stdin, workflow-tainted environment variables), sanitisers, sinks, and per-function summaries so calls and returns within the file are followed. |
| `code/shell.py`, `code/dockerfile.py` | Shell scripts (comments, single quotes and heredocs blanked, continuations joined) and Dockerfiles (instructions with continuations and the escape directive, stages, inherited `USER`, `ARG` defaults in `FROM`). |
| `code/crossfile.py` | Follows Python calls across files: each file's analysis exports which parameters of its functions reach which sinks (also through helpers in that file), and which calls into other modules pass tainted data on. The parent process indexes modules by their import names and links the exports, reporting a flow that crosses files at the sink with the path through each file. |
| `code/rules.py`, `code/__init__.py` | The AA1xx rules, which turn analyzer hits into findings rated by who controls the data, and the scan driver, which checks files in worker processes and returns findings and suppression markers. |
| `handoff.py` | From workflows into scripts: for each `run:` step that runs a script in the repository, which environment variables and arguments carry an outsider's input, so the code rules treat them as sources. |

## The analysis

### Scopes

Every step gets a `Scope`: what each name it can read (`env.X`, `steps.id.outputs.y`, `needs.job.outputs.z`,
`matrix.k`, `inputs.i`) holds, as a set of `Taint`s. A taint records its source (`github.event.comment.body`), a
description, its trust level (attacker-controlled, or "supplied by the caller" inside a reusable workflow), the hops
it took (`env.BODY`, `steps.parse.outputs.cmd`, ...), the call sites it entered through, and whether any hop was
inferred heuristically from a shell script.

Scopes are built in job order (`needs` sorted topologically) and step order, so a step only sees what earlier steps
produced.

### Shell effects

Writes to `$GITHUB_ENV`, `$GITHUB_OUTPUT` and `$GITHUB_PATH` are recognized in `run:` scripts, including through
shell variables (`echo "x=$BODY" >> "$GITHUB_OUTPUT"`) and heredocs. When a script writes outputs in a way the
patterns don't understand, the whole script's taint is attached to every output it declares, and the resulting
taint is marked *inferred*, which lowers the confidence of findings built on it.

### Cross-file fixed point

`analyze_all` analyzes every file, then repeats until nothing changes (at most 8 rounds):

* **Seeds:** the taint of `with:` inputs at each call site flows into the callee's `inputs.*`, tagged with the call
  site so a callee used by two callers keeps their data apart (context sensitivity).
* **Caller triggers:** a reusable workflow inherits the triggers of the workflows that call it, which is what
  decides severity.
* **Exports:** a composite action's `outputs` and a reusable workflow's `on.workflow_call.outputs` carry taint back
  to the caller's `steps.<id>.outputs` or `needs.<job>.outputs`, again only for the caller whose input caused it.

With `--resolve-remote`, fetched third-party files join the same fixed point.

### Severity and confidence

Severity comes from **who can trigger** the flow: anyone (`issues`, `issue_comment`, `pull_request_target`,
`workflow_run`, `discussion`, `gollum`) is critical; fork pull requests, which run with a read-only token and no
secrets, are medium; maintainer-only events (`workflow_dispatch`, `push`) are lower. Confidence says how sure the
path is: high when every hop follows from the workflow's structure, medium or low when a hop was inferred from shell
heuristics or depends on settings the file can't show. Findings are classed as **data-flow** (high-confidence
attacker data reaching a sink), **potential data-flow**, **configuration** (a dangerous setting with no traced
flow) or **informational**.

## Findings

A `Finding` carries its rule, severity, location (line and column of the exact expression), message, snippet,
details, fix hint, confidence and its reason, category, the threat path (`flow`, source first, sink last), the
impact on the job, and a fingerprint. The fingerprint hashes the rule, file, normalized code and the first sentence
of the message, but not line numbers or severity, so a finding keeps its identity when code moves or triggers change.

## Correlation

Some risks are only real in combination. A release job that restores a cache (AA014) is a configuration weakness;
when the same scan finds a way for outsiders to run code on the default branch (a critical AA001 or AA002), the
scanner raises AA014 to high, attaches the entry point and builds the full path: outsider → code execution →
default-branch cache → release.

## Design rules

* **Never execute scanned content.** Workflows, scripts and fetched files are parsed, never run.
* **Accuracy over coverage.** A rule that can't tell a safe pattern from a dangerous one reports at lower confidence
  or not at all; every false positive found in real repositories becomes a regression test.
* **Explainable output.** Each finding says where the data comes from, every hop it takes, where it lands, who can
  trigger it and what the attacker gains.
* **Minimal dependencies.** One runtime dependency, `ruamel.yaml`.
* **Offline by default.** Network access needs `--repo`, `--resolve-remote` or `--verify-pins`.
