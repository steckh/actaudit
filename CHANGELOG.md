# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project uses [semantic versioning](https://semver.org/).

## [Unreleased]

### Added

* **Code scanning.** actaudit now checks the rest of the repository too, with analyzers of its own and no new
  dependencies. `--scope` (or `scope:` in the config file) picks `all` (the default), `workflows` or `code`.
  * AA101 `secret-in-code`: credentials committed in any file, including token formats (Stripe, Google,
    GitLab, OpenAI, Anthropic, Slack and Discord webhooks and more), private keys, passwords in URLs,
    secret-named settings and committed `.env` files. Placeholders and templates are ignored, and tests and
    examples are rated low.
  * Python taint analysis over `ast`: AA110 command injection, AA111 code and template injection, AA112 SQL
    injection, AA113 unsafe deserialization, AA114 TLS verification off. It understands Flask, Django,
    FastAPI and other route parameters and request objects, follows calls and returns within a file and
    across the repository's modules (a view in one package calling a data layer in another), and rates by
    who controls the data.
  * Shell scripts: AA120 `curl | sh`, AA121 `eval`/`sh -c` on variables, AA122 TLS checks turned off.
  * Dockerfiles: AA130 root user, AA131 unverified downloads, AA132 unpinned base images, AA133 secrets
    baked into images.
* **Workflow input followed into scripts.** When a step runs `python scripts/x.py` or `./scripts/x.sh`, the
  environment variables and arguments carrying an outsider's input (an issue title, a branch name) are
  sources inside that script. A sink they reach is reported in the script as critical, with the path back
  to the workflow.
* GitHub links and `--repo` fetch the whole repository (one archive download, size-capped) when code is in
  scope.
* Inline suppressions work in any comment style: `# actaudit: ignore[AA101]`, `// ...`, `-- ...`, `<!-- ... -->`.
* The benchmark covers the code rules, with annotated Python, shell, Dockerfile, secrets and workflow-to-script
  fixtures.

### Changed

* The summary counts workflow and other files separately, and an empty scan says "No files to check found."

### Fixed

* Reports no longer depend on Python's hash seed: when two sources of a value were equally severe, which one
  a finding described could change from one run to the next.

## [0.2.0] - 2026-12-05

### Added

* **Confidence and categories.** Every finding has a confidence (high, medium, low) with its reason, and a category
  (data-flow, potential data-flow, configuration, informational).
* **Threat paths and impact.** Data-flow findings show the full path from source to sink, and what an attacker gains
  in that job (token permissions, secrets, OIDC).
* **`actaudit report`**: a self-contained HTML report with entry points, permissions, runners, secrets, dependency
  pinning, threat-path diagrams and findings. No JavaScript; a strict Content-Security-Policy.
* **Security score** (`--score`, on by default in `report`): computed only from findings, with the rules printed
  next to it; weights are configurable with `--score-weights`.
* **`actaudit fix`**: rewrites template injections in `run:` scripts to use `env:`, only where the rewrite keeps the
  script's behaviour; verifies every change by re-parsing and rescanning; lists the rest with suggestions.
* **Baselines**: `--baseline report.json` reports only new findings and gates CI on them; `actaudit compare` diffs
  two reports. Findings have stable fingerprints, also used in SARIF.
* **Remote resolution** (`--resolve-remote`): downloads third-party composite actions and reusable workflows
  (read-only, cached, with limits) and follows data flows into them.
* **Pin verification** (`--verify-pins`): checks that `@<sha> # vX.Y.Z` comments name a tag that points at that
  commit, and explains a mismatch (another release, behind the tag, or a commit that doesn't exist). It also asks
  the GitHub API whether an unpinned reference is a tag or a branch instead of guessing from the name.
* New rules: AA012 `mutable-dependency-chain`, AA013 `pin-comment-mismatch`, AA014 `cache-poisoning` (correlated
  with AA001/AA002 entry points), AA015 `remote-script-execution`.
* AA005 checks `container:` and `services:` images.
* **Config file**: `.github/actaudit.yml` (or `.actaudit.yml`) holds a repository's settings: severity thresholds,
  excludes, trusted owners, score weights, and ignores that are either global or limited to some files, with a
  reason. Command-line options win; `--config FILE` and `--no-config` override discovery.
* **GitHub annotations** (`-f github`): findings as workflow commands, shown on pull request lines without code
  scanning, so on private repositories too. Everything from scanned files is escaped. The action prints them by
  default (`annotations: false` turns that off).
* **pre-commit hook** (`id: actaudit`): scans the whole repository when a workflow, an action or the config
  changes.
* `workflow_run` workflows are checked against the workflows they listen to when those are scanned too: if none of
  them runs for pull requests, the run can't come from a fork.
* Label-only `pull_request_target` triggers (`types: [labeled]`) are recognised as a maintainer gate, also through
  reusable-workflow calls; so are team-membership and permission checks before a checkout.
* **Gate analysis** (`guards.py`): who can reach a job or step is now worked out by evaluating `if:` conditions
  with three-valued logic, per triggering event, both for an outsider acting alone and for a maintainer acting on
  an outsider's pull request. It follows `needs:` chains, jobs that only run when a permission check passes
  (`authorize` jobs, also in a caller of a reusable workflow), guard steps that fail the job for forks or for users
  outside an allow-list, the implied `success()`, and `if: false` jobs (now skipped). A same-repository gate lowers
  data-flow findings to low and drops pull request checkouts; a maintainer gate lowers them one level and names
  the gate.
* **Actions cache modes**: GitHub's read-only cache for events anyone can trigger (June 2026) and the `cache-mode`
  key (September 2026) are modelled. AA014 reports `cache-mode: write` or `write-only` in workflows outsiders can
  trigger, skips jobs with `cache-mode: none`, and only links a cache restore to an entry point that can still
  write the cache.
* **`actaudit init`** writes a commented `.github/actaudit.yml` with suggestions from a first scan (test-data
  directories to exclude, the repository owner to trust), and with `--workflow` a CI workflow that checks every
  pull request. Existing files are kept unless `--force`.
* **Friendlier output**: after a text report, a few next steps (the rule to read first, `actaudit fix` when it
  applies, a baseline for repositories with many findings); `-f compact` prints one `path:line:col` line per
  finding; `actaudit explain` wraps to the terminal; a mistyped command (`actaudit scna`) suggests the right one
  instead of scanning a path that doesn't exist; a file that isn't a workflow or action says so.
* **GitHub links**: `actaudit https://github.com/owner/name` scans a public repository, and links to a branch,
  tag, commit, pull request, workflow file or clone URL work too, as a path or with `--repo`. A link to one
  file reports only that file. `actaudit owner/name` with no such directory suggests `--repo`.
* `uses: $/path` (self-repository actions, July 2026) is understood: it loads the action from the workflow's own
  commit, so it doesn't run pull request code by itself; AA002 suggests it in place of `./path` after a checkout.
* Large repositories are parsed in parallel (`ACTAUDIT_SERIAL=1` turns that off), and expression scanning and the
  credential check are cached or pre-filtered: the largest repository tested (83 MB of workflows) went from
  195 to about 50 seconds with identical findings.
* Workflow-level `env:` secrets count toward a job's impact.
* Fuzz tests for the expression parser, the shell and JavaScript context scanners, and the whole pipeline on
  mutated workflows (`ACTAUDIT_FUZZ=N` runs N times more cases).
* PyPI metadata: project links, Python version classifiers, and README links made absolute for PyPI.
* `actaudit banner`: a giant neon pixel-art eye with a slit pupil over the name, in 24-bit colour, that opens,
  catches a sweep of light, glitches and blinks, with a plain ASCII fallback; `--svg` writes the animated SVG
  shown in the README.
* Taint now flows back out of composite actions and reusable workflows through their outputs, per caller.
* An annotated fixture corpus (77 cases) and `python -m actaudit.benchmark` for precision and recall per rule.
* Documentation: architecture, threat model, detection methodology, limitations, research notes; `SECURITY.md`,
  `CONTRIBUTING.md`, issue and pull request templates.
* CI: coverage, benchmark summary, dependency audit, CodeQL, self-audit with an HTML report, and a release workflow
  with build provenance attestations.
* [Real-world validation](docs/research/real-world-validation.md) against 11 large open-source projects, and the
  published RSSHub artifact poisoning bug (GHSL-2024-178) in the fixture corpus.

### Fixed

False positives found by scanning real projects, each with a regression test:

* Program lookups (`command -v node`), comments, inspection-only npm commands, files in `RUNNER_TEMP`, inline
  interpreter code (`node -e`), `./path` used as an argument, and a `.` at the end of a line are no longer read as
  running the checked-out code.
* Artifacts extracted outside the workspace (`/tmp`, `../`) are informational; one extracted to its own
  subdirectory is high only when a later step runs code from there. `gh run download` options on continuation
  lines are read.
* Tag and branch names are classified more carefully (`v1_5` is a tag, `v2.x` a branch); when the name doesn't
  say, the finding has medium confidence.
* Pin comments without a `v` (`# 4.1.7`), naming a branch, or repeating the SHA are matched correctly; a stale
  major-version comment is low, not a possible impostor commit.
* `--repo` uses the repository's canonical name, so a transferred repository's own workflows aren't called
  third-party, and a workflow fetched from the scanned repository at a ref is labelled as such.
* A second validation round on 103 projects (2,234 workflow files, no crashes) removed every critical false
  positive found there: same-repository guards with a literal `owner/repo` (now read from the parsed condition, so
  `||` no longer counts as a guard), JSON used as JavaScript code or inside a quoted heredoc, outputs of
  changed-files actions that hold no file names, `git fetch` without a checkout, pull request code checked out into
  a subdirectory that nothing runs, and test jobs on tags that can't publish (AA014).
* A third validation round on 203 more projects (5,085 workflow files, no crashes) took critical findings from 45
  to 0 and high from 205 to 161 by fixing these false positives: guard steps and authorization jobs that keep
  outsiders out, `event_name != 'workflow_run' || same-repo` conditions, checkouts of a branch name (which resolve
  in the base repository, never the fork), SHA checkouts after `merged == true`, outside scripts run from a pull
  request directory, `if: false` jobs, artifact downloads in jobs that only run for the repository's own
  branches (AA003). A guard step only counts when its comparison is what fails the job, and shell variables
  are matched case-sensitively, so decoy checks don't hide a finding.
* Jobs with a read-only token and no secrets that check out pull request code are high, not critical, with a note
  on what the code can still reach (runner, outputs, artifacts, a writable cache).
* `gh pr checkout N && make` on one line is now seen as running the checkout (it was medium, now critical).
* The message for critical injections no longer claims the token can write when `permissions:` limits it.
* The dependency audit in CI checks the installed dependencies themselves, instead of failing on actaudit not
  being on PyPI.

### Security

* Hardcoded credentials are masked in every line actaudit quotes (text, JSON, SARIF, HTML and the `fix` diff),
  not only in AA010's message, so a report, CI log or code-scanning upload never repeats a leaked credential
  in full. Found by CodeQL on this release's pull request.
* Local `uses: ./...` references can't resolve outside the repository root.
* The GitHub token is sent as an unredirected header, so a redirect can't carry it to another host.
* Text output escapes control characters and bidirectional overrides from scanned files.

## [0.1.0] - 2026-12-04

First release: rules AA001-AA011, taint tracking across steps, jobs, local reusable workflows and composite actions,
trigger-aware severity, text, JSON and SARIF output, `--repo`, and the GitHub Action.

[0.2.0]: https://github.com/steckh/actaudit/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/steckh/actaudit/releases/tag/v0.1.0
