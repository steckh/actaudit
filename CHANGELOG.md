# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project uses [semantic versioning](https://semver.org/).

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
* Fuzz tests for the expression parser, the shell and JavaScript context scanners, and the whole pipeline on
  mutated workflows (`ACTAUDIT_FUZZ=N` runs N times more cases).
* PyPI metadata: project links, Python version classifiers, and README links made absolute for PyPI.
* `actaudit banner`: a giant watching eye over the name, as animated 24-bit terminal art with a plain ASCII
  fallback; `--svg` writes the animated SVG shown in the README.
* Taint now flows back out of composite actions and reusable workflows through their outputs, per caller.
* An annotated fixture corpus (71 cases) and `python -m actaudit.benchmark` for precision and recall per rule.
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
