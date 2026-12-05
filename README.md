# actaudit

[![CI](https://github.com/steckh/actaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/steckh/actaudit/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

**actaudit is a static security auditor for GitHub Actions. It finds the workflow bugs attackers actually
exploit and rates how exploitable each one is.**

GitHub Actions workflows run with your repository's secrets and a token that can push code. A single
`${{ github.event.issue.title }}` in a `run:` script, or a `pull_request_target` workflow that checks out a
fork's code, lets anyone with a GitHub account run commands with those privileges. Bugs like these have been
exploited for real: "pwn request" takeovers of popular projects, and the 2025 supply-chain compromise of
[tj-actions/changed-files](https://www.cve.org/CVERecord?id=CVE-2025-30066), which a mutable version tag let
spread. They are also easy to miss in review.

actaudit reads your workflows the way the runner does. It parses every `${{ }}` expression and tracks where
attacker-controlled data flows: through `env:`, `$GITHUB_ENV`, step outputs, job outputs and matrices, and
into local reusable workflows and composite actions. It rates each finding by **who can trigger it**.

```text
$ actaudit lab/vulnerable-repo/.github/workflows/pr-preview.yml

.github/workflows/pr-preview.yml
  22:16    CRITICAL AA002 untrusted-checkout
           This `pull_request_target` workflow checks out the pull request's own code and then runs
           it. Anyone who can open a pull request can execute code with this workflow's secrets and
           write access (a "pwn request").
           22 | ref: ${{ github.event.pull_request.head.sha }}
                     ^
           checks out: github.event.pull_request.head.sha
           then runs: step `npm ci && npm run build` (line 28)
           fix: Build untrusted code in a separate `pull_request` workflow with no secrets, or never
                run it here.

  34:85    CRITICAL AA001 template-injection
           `${{ github.head_ref }}` is pasted into a shell script before it runs. Anyone with a
           GitHub account can set it via `pull_request_target`, which runs with repository secrets
           and a GITHUB_TOKEN that can write.
           34 | ...event.pull_request.number }} --body "Preview for ${{ github.head_ref }} is ready"
                                                                    ^
           source: github.head_ref (pull request branch name)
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

[docs/rules.md](docs/rules.md) documents every rule, with the attack and the fix. You can also run `actaudit explain AA002`.

## How it works

Most workflow linters grep for `${{ github.event.issue.title }}` inside `run:`. That misses the many indirect
ways untrusted data reaches a script, and it flags safe code. actaudit models the data flow instead:

```mermaid
flowchart LR
    A["github.event.comment.body<br/>(anyone can write it)"] --> B["env.BODY"]
    B --> C["echo &quot;cmd=$BODY&quot; >> $GITHUB_OUTPUT"]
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
* **Cross-file analysis.** Inputs passed to local reusable workflows and composite actions carry their taint, and
  the caller's triggers, into the callee. That covers both `uses: ./.github/workflows/x.yml` and the newer `$/`
  self-repository form. The finding lands on the line that is actually vulnerable, with the full path in its details.
* **Trigger-aware severity.** The same expression is critical in an `issues` workflow, because anyone can open an
  issue and the job has secrets. It is medium under `pull_request`, because runs from forks get no secrets, and
  low when no trigger fills it in at all. Severity depends on who can reach the code, not only on the pattern.
* **Precise locations.** Each finding points at the exact line and column of the expression, even inside
  multi-line scripts, so it shows up as an inline annotation in GitHub code scanning.

## Install

```bash
pip install git+https://github.com/steckh/actaudit
```

actaudit requires Python 3.10 or later. Its only dependency is `ruamel.yaml`.

## Usage

```bash
actaudit                                   # scan the current repository
actaudit path/to/repo other/workflow.yml   # scan files or directories
actaudit --repo owner/name                 # fetch a public repo's workflows (read-only) and scan them
actaudit --repo owner/name@v2.1.0          # ...at a specific ref

actaudit -f sarif -o actaudit.sarif        # SARIF 2.1.0 for GitHub code scanning
actaudit -f json                           # machine-readable output
actaudit --min-severity medium             # hide low and info findings
actaudit --fail-on critical                # exit 1 only on critical findings (default: high; or `none`)
actaudit --ignore AA005,excessive-permissions
actaudit --trust-owner my-org              # check my-org/* pins like first-party ones

actaudit rules                             # list the rules
actaudit explain untrusted-checkout        # full documentation for one rule
```

Exit codes:

* `0`: no findings at or above `--fail-on`
* `1`: findings at or above `--fail-on`
* `2`: usage or input errors

To suppress a finding you have reviewed, add a comment on its line or on the line above:

```yaml
- run: echo "${{ inputs.tag }}"  # actaudit: ignore[AA001]
```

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

Findings then appear in the repository's **Security → Code scanning** tab and as annotations on pull requests.

| Input | Default | Description |
|-------|---------|-------------|
| `path` | `.` | Directory or file to scan |
| `format` | `sarif` | `sarif`, `json` or `text` |
| `output` | `actaudit.sarif` | File to write the report to |
| `min-severity` | `low` | Hide findings below this severity |
| `fail-on` | `high` | Fail the step on findings at least this severe, or `none` |
| `args` | | Extra arguments, such as `--ignore AA005 --trust-owner my-org` |

## Try it: the lab

[`lab/vulnerable-repo`](lab/vulnerable-repo) is a small repository whose workflows contain every vulnerability
class above, with comments explaining each attack. [`lab/fixed-repo`](lab/fixed-repo) is the same repository
after fixing them.

```text
$ actaudit lab/vulnerable-repo
Found 23 issues (7 critical, 12 high, 4 medium) in 8 of 8 files.

$ actaudit lab/fixed-repo
No issues found in 8 files.
```

Diffing the two directories makes a compact guide to securing GitHub Actions. Both are part of the test suite.

## Validation

Beyond its unit tests, actaudit was run against the workflows of several large open-source projects: Python,
Node.js, PyTorch, VS Code, React, Next.js, Home Assistant and Rust, about 380 workflow files in all. This turned up
real-world patterns that synthetic tests miss: the new `uses: $/...` syntax, `event_name == 'pull_request' && head.sha`
guards, placeholder values like `github-token: no-authentication`, and organizations pinning their own actions to
`@main`. Each one became a regression test in [`tests/test_regressions.py`](tests/test_regressions.py).

## Project layout

```
src/actaudit/
  expressions.py   tokenizer, parser and taint evaluator for ${{ }} expressions
  taint.py         catalog of attacker-controlled contexts; trigger-aware severity
  analysis.py      per-step scopes and taint propagation, cross-file fixed point
  workflow.py      typed views over workflows, jobs, steps and `uses:` references
  yamlio.py        YAML loading with line and column tracking
  rules/           one module per rule (AA001-AA011)
  scanner.py       discovery, rule execution, suppressions
  reporting.py     text, JSON, SARIF and Markdown output
  remote.py        read-only fetch of a public repository's workflows
  cli.py           command-line interface
lab/               deliberately vulnerable and fixed demo repositories
tests/             unit, end-to-end and regression tests
```

## Limitations

actaudit is a static analyzer, so it reasons about what a workflow *could* do:

* It doesn't fetch third-party actions. Apart from a built-in list of known actions, it can't track taint through
  remote composite actions or see what a remote action does with its inputs.
* It matches shell scripts with heuristics, not a full shell parser, so it can miss unusual `$GITHUB_OUTPUT` writes.
* Gates such as labels, `author_association` checks and protected environments lower a finding's severity instead
  of suppressing it, because whether they are safe depends on settings the file can't show.

## Roadmap

- [ ] Resolve and analyze remote composite actions and reusable workflows, with caching
- [ ] `--fix` for template injection (rewrite `${{ }}` in scripts to `env:` variables)
- [ ] Cache-poisoning detection (`actions/cache` in privileged workflows)
- [ ] A config file for per-repository trusted owners and ignores

## Responsible use

actaudit only reads workflow files. `--repo` downloads public files through GitHub's API and sends nothing else.
If it finds a vulnerability in someone else's project, report it privately through that project's security
policy instead of opening a public issue.

## License

[MIT](LICENSE)
