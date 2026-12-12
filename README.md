<p align="center">
  <img src="docs/assets/banner.svg" width="768" alt="actaudit: a giant neon pixel-art eye with a slit pupil, watching over the name. Static security auditor for GitHub Actions.">
</p>

# actaudit

[![CI](https://github.com/steckh/actaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/steckh/actaudit/actions/workflows/ci.yml)
[![Security](https://github.com/steckh/actaudit/actions/workflows/security.yml/badge.svg)](https://github.com/steckh/actaudit/actions/workflows/security.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

**actaudit is a static security auditor for GitHub Actions and the code around them. It finds the workflow
bugs attackers actually exploit, plus injection bugs and leaked secrets in your Python, shell and Dockerfiles,
and rates how exploitable each one is.**

GitHub Actions workflows run with your repository's secrets and a token that can push code. A single
`${{ github.event.issue.title }}` in a `run:` script, or a `pull_request_target` workflow that checks out a
fork's code, lets anyone with a GitHub account run commands with those privileges. Bugs like these have been
exploited for real: "pwn request" takeovers of popular projects, and the 2025 supply-chain compromise of
[tj-actions/changed-files](https://www.cve.org/CVERecord?id=CVE-2025-30066), which a mutable version tag let
spread. They are also easy to miss in review.

actaudit reads your workflows the way the runner does. It parses every `${{ }}` expression and tracks where
attacker-controlled data flows: through `env:`, `$GITHUB_ENV`, step outputs, job outputs and matrices, and
into and back out of reusable workflows and composite actions, local or (optionally) third-party. Each finding
says **who can trigger it**, how sure actaudit is, the full path from source to sink, what the attacker gains, and
how to fix it. `actaudit fix` can apply the fix for you.

It reads the rest of the repository too. It finds credentials committed in any file. In Python, a taint
analysis follows request data, arguments and input into shells, `eval`, SQL queries, templates and `pickle`.
Shell scripts are checked for `eval` and `curl | sh`, and Dockerfiles for root users and baked-in secrets.
Because it knows your workflows, it also follows an issue title or a branch name from a workflow's `env:`
*into the script the step runs*. A general-purpose code scanner can't see that hand-off.

```text
$ actaudit lab/vulnerable-repo/.github/workflows/pr-preview.yml

.github/workflows/pr-preview.yml
  22:16    CRITICAL AA002 untrusted-checkout  [data-flow, high confidence]
           This `pull_request_target` workflow checks out the pull request's own code and then runs
           it. Anyone who can open a pull request can execute code with this workflow's secrets and
           write access (a "pwn request").
           22 | ref: ${{ github.event.pull_request.head.sha }}
                     ^
           checks out: github.event.pull_request.head.sha
           then runs: step `npm ci && npm run build` (line 28)
           path: pull request code (github.event.pull_request.head.sha)
              -> checked out at line 22
              => step `npm ci && npm run build` (line 28)
           impact: GITHUB_TOKEN can write: pull-requests
           fix: Build untrusted code in a separate `pull_request` workflow with no secrets, or never
                run it here.

  34:85    CRITICAL AA001 template-injection  [data-flow, high confidence]
           `${{ github.head_ref }}` is pasted into a shell script before it runs. Anyone with a
           GitHub account can set it via `pull_request_target`, which runs with repository secrets
           and, unless `permissions:` limits it, a GITHUB_TOKEN that can write.
           34 | ...event.pull_request.number }} --body "Preview for ${{ github.head_ref }} is ready"
                                                                    ^
           path: github.head_ref (pull request branch name)
              => shell script in step 'Comment with the preview link' (line 34)
           impact: GITHUB_TOKEN can write: pull-requests
           fix: Pass the value through `env:` and reference it as "$VAR" in the script instead of
                using `${{ }}`.

Found 2 issues (2 critical) in 1 of 1 file.
```

## What it detects

| ID | Rule | Finds |
|----|------|-------|
| [AA001](docs/rules.md#aa001-template-injection) | `template-injection` | Attacker-controlled `${{ }}` pasted into a `run:` script or `actions/github-script` code |
| [AA002](docs/rules.md#aa002-untrusted-checkout) | `untrusted-checkout` | `pull_request_target`, `workflow_run` and `issue_comment` workflows that check out and run PR code ("pwn requests") |
| [AA003](docs/rules.md#aa003-artifact-poisoning) | `artifact-poisoning` | `workflow_run` jobs that unpack artifacts from an untrusted run into the workspace |
| [AA004](docs/rules.md#aa004-env-injection) | `env-injection` | Untrusted data written to `$GITHUB_ENV` or `$GITHUB_PATH`, or into `NODE_OPTIONS`, `LD_PRELOAD`, `BASH_ENV` and similar |
| [AA005](docs/rules.md#aa005-unpinned-uses) | `unpinned-uses` | Actions and reusable workflows on mutable tags or branches; flags known-compromised actions |
| [AA006](docs/rules.md#aa006-excessive-permissions) | `excessive-permissions` | `write-all`, or no `permissions:` block (rated higher when anyone can trigger the workflow) |
| [AA007](docs/rules.md#aa007-secrets-exposure) | `secrets-exposure` | `toJSON(secrets)`, dynamic `secrets[...]` lookups, `secrets: inherit` to third parties |
| [AA008](docs/rules.md#aa008-self-hosted-runner) | `self-hosted-runner` | Pull request jobs running on self-hosted runners |
| [AA009](docs/rules.md#aa009-credential-persistence) | `credential-persistence` | Checkout tokens uploaded inside an artifact ("ArtiPACKED"), taking upload-artifact versions into account |
| [AA010](docs/rules.md#aa010-hardcoded-secret) | `hardcoded-secret` | GitHub, AWS, Slack, npm and PyPI tokens, private keys and literal passwords in workflow files |
| [AA011](docs/rules.md#aa011-spoofable-bot-check) | `spoofable-bot-check` | `if: github.actor == 'dependabot[bot]'` gates in privileged workflows, which attackers can satisfy |
| [AA012](docs/rules.md#aa012-mutable-dependency-chain) | `mutable-dependency-chain` | SHA-pinned actions that themselves use mutable references (with `--resolve-remote`) |
| [AA013](docs/rules.md#aa013-pin-comment-mismatch) | `pin-comment-mismatch` | `@<sha> # v1.2.3` comments naming a tag that doesn't point at that commit (with `--verify-pins`) |
| [AA014](docs/rules.md#aa014-cache-poisoning) | `cache-poisoning` | Release and publishing jobs that restore caches other default-branch workflows can poison; raised to high when an entry point exists |
| [AA015](docs/rules.md#aa015-remote-script-execution) | `remote-script-execution` | `curl ... \| sh`, `bash <(curl ...)` and similar downloads run without verification |

**In the rest of the repository** (on by default; `--scope workflows` turns it off):

| ID | Rule | Finds |
|----|------|-------|
| [AA101](docs/rules.md#aa101-secret-in-code) | `secret-in-code` | Tokens (GitHub, AWS, Stripe, Google, GitLab, Slack, OpenAI, Anthropic and more), private keys, passwords in URLs, secret-named settings and committed `.env` files, in any file |
| [AA110](docs/rules.md#aa110-python-command-injection) | `python-command-injection` | Data reaching `os.system`, `subprocess(..., shell=True)` or `sh -c` in Python |
| [AA111](docs/rules.md#aa111-python-code-injection) | `python-code-injection` | Data reaching `eval`, `exec` or a server-side template's source |
| [AA112](docs/rules.md#aa112-python-sql-injection) | `python-sql-injection` | SQL built by string formatting and passed to `execute`, `raw`, `read_sql`, `text()` and similar |
| [AA113](docs/rules.md#aa113-python-unsafe-deserialization) | `python-unsafe-deserialization` | `pickle`, `marshal`, `dill`, `torch.load`, `numpy` pickles and unsafe `yaml.load` |
| [AA114](docs/rules.md#aa114-python-tls-verification-off) | `python-tls-verification-off` | `verify=False` and unverified SSL contexts |
| [AA120](docs/rules.md#aa120-shell-remote-script) | `shell-remote-script` | `curl ... \| sh` in shell scripts |
| [AA121](docs/rules.md#aa121-shell-eval-injection) | `shell-eval-injection` | `eval`, `sh -c` and `bash -c` on text containing variables |
| [AA122](docs/rules.md#aa122-shell-insecure-download) | `shell-insecure-download` | `curl -k`, `wget --no-check-certificate`, `http.sslVerify=false` |
| [AA130](docs/rules.md#aa130-dockerfile-runs-as-root) | `dockerfile-runs-as-root` | Images whose final stage runs as root |
| [AA131](docs/rules.md#aa131-dockerfile-remote-script) | `dockerfile-remote-script` | `RUN curl ... \| sh` and `ADD <url>` without `--checksum` |
| [AA132](docs/rules.md#aa132-dockerfile-unpinned-image) | `dockerfile-unpinned-image` | `FROM` images with no tag or `:latest` |
| [AA133](docs/rules.md#aa133-dockerfile-secret-in-build) | `dockerfile-secret-in-build` | Secrets in `ENV`/`ARG`, secret build arguments and credential files copied into images |

[docs/rules.md](docs/rules.md) documents every rule, with the attack and the fix. You can also run `actaudit explain AA002`.

## How it works

Most workflow linters grep for `${{ github.event.issue.title }}` inside `run:`. That misses the many indirect
ways untrusted data reaches a script, and it flags safe code. actaudit models the data flow instead:

```mermaid
flowchart LR
    A["github.event.comment.body<br/>(anyone can write it)"] --> B["env.BODY"]
    B --> C["echo #quot;cmd=$BODY#quot; >> $GITHUB_OUTPUT"]
    C --> D["steps.parse.outputs.cmd"]
    D --> E["job output → needs.parse.outputs.cmd"]
    E --> F["matrix / reusable workflow input"]
    F --> G["run: deploy ${{ ... }}  ⚠ sink"]
```

* **A real expression parser.** actaudit tokenizes `${{ }}` expressions and parses them into a syntax tree. It
  knows that `contains(github.event.issue.title, 'bug')`, `x == 'y'` and `!x` produce booleans, which are safe,
  while `format()`, `join()`, `toJSON()` and `a || b` pass text through. `a && b` can only yield `b` or a falsy `a`.
* **Taint propagation.** Untrusted data is followed through `env:` at every level, writes to `$GITHUB_ENV` and
  `$GITHUB_OUTPUT` (including through shell variables), github-script results, job `outputs` and `needs`,
  `strategy.matrix`, and actions known to emit attacker-controlled text, such as changed-file lists.
* **Cross-file analysis.** Inputs passed to reusable workflows and composite actions carry their taint, and the
  caller's triggers, into the callee, and their outputs carry it back, separately for each caller. With
  `--resolve-remote` this includes third-party actions; findings inside them are reported at your `uses:` line.
* **Confidence and threat paths.** Each finding is classed as a confirmed data flow, a potential one, a
  configuration issue or informational, with a confidence and its reason, the hop-by-hop path and the job's
  privileges. Related findings are correlated: a cache restored by a release job becomes high when another workflow
  lets outsiders run code on the default branch.
* **Trigger-aware severity.** The same expression is critical in an `issues` workflow, because anyone can open an
  issue and the job has secrets. It is medium under `pull_request`, because runs from forks get no secrets, and
  low when no trigger fills it in at all. Severity depends on who can reach the code, not only on the pattern.
* **Precise locations.** Each finding points at the exact line and column of the expression, even inside
  multi-line scripts, so it shows up as an inline annotation in GitHub code scanning.
* **Code, with the same model.** Python files are parsed with Python's own `ast`. The analysis follows values
  through assignments, branches, f-strings, `%`, `.format()`, `+`, and calls and returns of functions, also
  across modules: a view that hands `request.form["name"]` to a data layer in another package is reported at
  the query, with the path through both files. Sanitisers such as `shlex.quote` and `int()` clear values.
  Severity follows who controls the data:
  - a web request (Flask, Django, FastAPI, Starlette, aiohttp, Tornado route parameters and request objects) or a
    workflow's untrusted input is critical;
  - command-line arguments, stdin and values it can't trace are low.
* **From workflows into scripts.** When a step runs `python scripts/x.py`, `./scripts/x.sh` or `bash x.sh`,
  the environment variables and arguments it passes carry their workflow taint into the script. An issue
  title read with `os.environ["TITLE"]` and passed to `subprocess.run(..., shell=True)` is reported in the
  script as critical, with the path back to the workflow.

## Install

```bash
pip install git+https://github.com/steckh/actaudit
```

actaudit requires Python 3.10 or later. Its only dependency is `ruamel.yaml`.

## Usage

```bash
actaudit init                              # set up a repository: config file (+ CI workflow with --workflow)
actaudit                                   # scan the current repository
actaudit path/to/repo other/workflow.yml   # scan files or directories
actaudit https://github.com/owner/name     # fetch a public repo's workflows (read-only) and scan them
actaudit https://github.com/owner/name/pull/123   # ...as a pull request would change them
actaudit --repo owner/name@v2.1.0          # ...at a branch, tag or commit
actaudit --scope workflows                 # GitHub Actions only (the default, all, also checks the code)
actaudit --scope code                      # only the code: secrets, Python, shell, Dockerfiles

actaudit -f sarif -o actaudit.sarif        # SARIF 2.1.0 for GitHub code scanning
actaudit -f compact                        # one line per finding, path:line:col first
actaudit -f json                           # machine-readable output
actaudit -f github                         # annotations on pull request lines, from any CI step
actaudit --min-severity medium             # hide low and info findings
actaudit --fail-on critical                # exit 1 only on critical findings (default: high; or `none`)
actaudit --ignore AA005,excessive-permissions
actaudit --trust-owner my-org              # check my-org/* pins like first-party ones

actaudit rules                             # list the rules
actaudit explain untrusted-checkout        # full documentation for one rule
actaudit banner                            # the banner above, animated in your terminal
```

**Getting started.** `actaudit init` writes `.github/actaudit.yml` with the default settings, commented, and
suggestions from a first scan (directories of test workflows to exclude, your organization's actions to trust);
`--workflow` also writes a CI workflow that checks every pull request. After a scan, actaudit suggests what to
do next: the rule to read about first, `actaudit fix` when it can rewrite the problem for you, and a baseline
when a repository has many findings to adopt at once. A mistyped command (`actaudit scna`) is caught rather
than scanned as a path.

**HTML report.** `actaudit report -o report.html` writes a self-contained page: entry points that outsiders can
trigger, each workflow's permissions, runners and secrets, how dependencies are pinned, every finding with its
threat path, and an optional score whose deductions are listed rule by rule (`--no-score` to leave it out,
`--score-weights critical=30,high=10` to change it). `--score` adds the score to text and JSON output too.

**Automatic fixes.** `actaudit fix` shows a diff that moves untrusted `${{ }}` out of `run:` scripts into `env:`;
`actaudit fix --write` applies it. It only rewrites contexts where that keeps the script's behaviour (double-quoted
strings, unquoted heredocs, comments, in bash, sh or PowerShell), checks that each file still parses to the same
workflow plus the intended change, and rescans to confirm the injections are gone and nothing new appeared. Other
cases are listed with a suggested edit. It never touches permissions.

```diff
       - name: Log the new issue
         run: |
-          echo "New issue: ${{ github.event.issue.title }}"
+          echo "New issue: ${ISSUE_TITLE}"
+        env:
+          ISSUE_TITLE: ${{ github.event.issue.title }}
```

**Baselines.** Adopting actaudit on a large repository, accept what exists and fail only on what is new:

```bash
actaudit -f json -o baseline.json --fail-on none   # once, on the main branch
actaudit --baseline baseline.json                   # in CI: reports and fails only on new findings
actaudit compare old.json new.json                  # what changed between two reports
```

Findings are matched by a fingerprint of the rule, file, code and message, not line numbers, so moving code
doesn't make old findings look new.

**Third-party dependencies** (network access, read-only, off by default):

```bash
actaudit --resolve-remote   # download the composite actions and reusable workflows you use; follow flows into them
actaudit --verify-pins      # check that `@<sha> # v1.2.3` comments match the tag (GitHub API)
```

Downloads are cached (`--cache-dir`, `--no-cache`): files at a commit SHA forever, tags and branches for a day.
Set `GITHUB_TOKEN` for a higher API rate limit.

Exit codes:

* `0`: no findings at or above `--fail-on`
* `1`: findings at or above `--fail-on`
* `2`: usage or input errors

To suppress a finding you have reviewed, add a comment on its line or on the line above:

```yaml
- run: echo "${{ inputs.tag }}"  # actaudit: ignore[AA001]
```

**Configuration.** Settings shared by everyone who scans the repository go in `.github/actaudit.yml` (or
`.actaudit.yml`), which actaudit finds by itself. Options on the command line win; `--no-config` ignores the file and
`--config FILE` reads another one.

```yaml
min-severity: low
fail-on: high                  # or `none`
exclude: ["tests/fixtures/*"]  # globs, relative to the repository root
trust-owners: [my-org]
score-weights: {critical: 30, high: 10}
ignore:
  - AA005                      # a rule everywhere, by id or name
  - rule: untrusted-checkout   # or only in some files, with the reason on record
    paths: [".github/workflows/benchmark.yml"]
    reason: runs only after a maintainer approves it
```

**pre-commit.** To check workflows before they are committed, add this to `.pre-commit-config.yaml`. It scans the
whole repository whenever a workflow, an action or the config file changes, so flows between reusable workflows
and their callers are followed.

```yaml
repos:
  - repo: https://github.com/steckh/actaudit
    rev: v0.2.0
    hooks:
      - id: actaudit
```

**GitHub links.** Paste any github.com link to a public repository, as a path or with `--repo`: the repository
page, a branch or folder (`/tree/...`, also with `/` in the branch name), a tag (`/releases/tag/...`), a commit, a
pull request (its head commit, from a fork too), or a clone URL (`git@github.com:owner/name.git`). A link to one
workflow file (`/blob/.../ci.yml`) reports that file, after following flows from the rest of the repository.

`--repo` calls the GitHub API without authentication, which allows 60 requests an hour. Set `GITHUB_TOKEN` for a
higher limit. It lists only the repository root and `.github/`, so it takes three API calls even for very large
monorepos.

## Use it in GitHub Actions

```yaml
name: Workflow security
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  actaudit:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # to upload SARIF
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: steckh/actaudit@50a4379b87e4634d5d1f50df9c853390f6749951 # v0.1.0
        with:
          fail-on: high
      - uses: github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934 # v4.39.5
        if: always()
        with:
          sarif_file: actaudit.sarif
```

Findings then appear in the repository's **Security → Code scanning** tab. The action also prints them as
annotations on the changed lines of pull requests, which works on private repositories without code scanning
(`annotations: false` turns that off).

| Input | Default | Description |
|-------|---------|-------------|
| `path` | `.` | Directory or file to scan |
| `format` | `sarif` | `sarif`, `json`, `text`, `compact`, `html` or `github` |
| `output` | `actaudit.sarif` | File to write the report to |
| `min-severity` | `low` | Hide findings below this severity |
| `fail-on` | `high` | Fail the step on findings at least this severe, or `none` |
| `args` | | Extra arguments, such as `--ignore AA005 --trust-owner my-org` |
| `annotations` | `true` | Also annotate findings on pull request lines |

Settings in `.github/actaudit.yml` apply here too.

## Try it: the lab

[`lab/vulnerable-repo`](lab/vulnerable-repo) is a small repository whose workflows contain every vulnerability
class above, with comments explaining each attack. [`lab/fixed-repo`](lab/fixed-repo) is the same repository
after fixing them.

```text
$ actaudit lab/vulnerable-repo
Found 26 issues (7 critical, 13 high, 5 medium, 1 low) in 9 of 9 files.

$ actaudit lab/fixed-repo
No issues found in 9 files.
```

Diffing the two directories makes a compact guide to securing GitHub Actions. Both are part of the test suite.

## Accuracy

actaudit is measured against an annotated corpus of 77 cases in [`tests/fixtures`](tests/fixtures): vulnerable
workflows, safe look-alikes that must not be flagged, and parser edge cases. Each case states the exact findings
expected, with severity, and `python -m actaudit.benchmark tests/fixtures` reports precision and recall per rule.
The current results are in [docs/benchmark.md](docs/benchmark.md); the test suite fails if they drift.

It has also been run against the workflows of more than 300 large open-source projects (7,500+ files: Kubernetes
tools, Terraform, Grafana, Django, Rust, Go, Node.js and Python ecosystems, and others) without a crash or parse
error. Patterns found there that synthetic tests miss became regression tests
([`tests/test_real_world.py`](tests/test_real_world.py)), among them: same-repository guards written with a literal
`owner/repo`, JSON passed as JavaScript code (`const x = ${{ toJSON(...) }};`), JSON in a quoted heredoc,
`git fetch` of a pull request without a checkout, PR code checked out into a subdirectory that nothing runs,
maintainer permission checks, label-gated triggers followed through reusable workflows, `workflow_run`
workflows whose upstream workflow never runs for forks, guard steps and authorization jobs, merged-only runs,
branch-name checkouts that can't reach a fork, and GitHub's read-only cache for untrusted events. See [real-world validation](docs/research/real-world-validation.md).

## Documentation

* [Rules](docs/rules.md): every rule, with the attack and the fix
* [Architecture](docs/architecture.md) and [detection methodology](docs/detection-methodology.md)
* [Threat model](docs/threat-model.md): attacks on workflows, and how actaudit protects itself from hostile input
* [Limitations](docs/limitations.md)
* Research: [the GitHub Actions attack surface](docs/research/attack-surface.md),
  [supply-chain risks](docs/research/supply-chain.md), [real-world validation](docs/research/real-world-validation.md)

## Project layout

```
src/actaudit/
  expressions.py   tokenizer, parser and taint evaluator for ${{ }} expressions
  taint.py         catalog of attacker-controlled contexts; trigger-aware severity
  analysis.py      per-step scopes and taint propagation, cross-file fixed point
  workflow.py      typed views over workflows, jobs, steps and `uses:` references
  yamlio.py        YAML loading with line and column tracking
  credentials.py   finding hardcoded credentials, and masking them in everything actaudit prints
  guards.py        who can reach a job: `if:` conditions, needs chains, guard steps, callers
  jscontext.py     where a ${{ }} sits in JavaScript (code, string, template literal, comment)
  impact.py        what code execution in a job is worth: token permissions, secrets, OIDC
  init.py          `actaudit init`: starter config and CI workflow
  rules/           one module per rule (AA001-AA015)
  scanner.py       discovery, rule execution, suppressions, correlation, baselines
  reporting.py     text, JSON, SARIF, GitHub annotation and Markdown output
  html_report.py   the HTML report; posture.py and score.py feed it
  fix.py           shell-aware rewriting of template injections, with verification
  baseline.py      fingerprint-based comparison of reports
  resolve.py       optional resolution of third-party actions and reusable workflows
  remote.py        read-only GitHub downloads
  benchmark.py     precision and recall against the fixture corpus
  cli.py           command-line interface
  config.py        the per-repository config file (.github/actaudit.yml)
  banner.py        the eye: terminal pixel art, ASCII fallback and the README's SVG
  eye_art.py       the eye's pixels and palette
lab/               deliberately vulnerable and fixed demo repositories
tests/             unit, end-to-end and regression tests; tests/fixtures is the annotated corpus
docs/              rules, architecture, threat model, methodology, limitations, research
```

## Limitations

actaudit is a static analyzer, so it reasons about what a workflow *could* do:

* It can't see repository settings (default token permissions, fork approval, environment reviewers); findings that
  depend on them have lower confidence and say why.
* Without `--resolve-remote`, third-party actions are opaque apart from a built-in list; even with it, JavaScript
  and Docker actions are black boxes.
* It matches shell scripts with heuristics, not a full shell parser, so it can miss unusual `$GITHUB_OUTPUT` writes.
* The Python analysis follows calls to functions and class methods it can resolve through imports, not calls
  through instances (`dao = UserDAO(); dao.create(...)`) or dynamic dispatch, and treats parameters as untrusted
  only when it can see the caller or a web framework route. Other languages are checked for secrets only.

[docs/limitations.md](docs/limitations.md) has the full list.

## Roadmap

- [x] Resolve and analyze remote composite actions and reusable workflows, with caching
- [x] `actaudit fix` for template injection
- [x] Cache-poisoning detection, correlated with entry points
- [x] HTML report, baselines, score
- [x] A config file for per-repository trusted owners, ignores and score weights
- [x] GitHub annotations and a pre-commit hook
- [x] Code scanning: secrets in any file; Python, shell and Dockerfile rules; workflow inputs followed into scripts
- [ ] JavaScript/TypeScript and Go analyzers; Python calls through instances
- [ ] Publish to PyPI
- [ ] Fixes for more rules (permissions blocks, pinning) as reviewable suggestions

## Responsible use

actaudit only reads workflow files. `--repo`, `--resolve-remote` and `--verify-pins` download public files through
GitHub's API and send nothing else. If it finds a vulnerability in someone else's project, report it privately
through that project's security policy instead of opening a public issue. To report a vulnerability in actaudit
itself, see [SECURITY.md](SECURITY.md); to contribute, see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
