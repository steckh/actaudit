# Real-world validation

The fixture corpus measures precision and recall on cases someone thought to write down. Real workflows contain
patterns nobody thought of, so actaudit is also run against the workflows of large open-source projects, and every
serious finding is checked by hand. Each false positive found this way became a regression test.

## Method

* **Corpus** (December 2026, actaudit 0.2.0): the default branches of python/cpython, nodejs/node, microsoft/vscode,
  pytorch/pytorch, vercel/next.js, facebook/react, home-assistant/core, rust-lang/rust, kubernetes/kubernetes,
  pypa/pip and astral-sh/uv. 442 workflow and action files in all (kubernetes/kubernetes had none).
* **Command**: `actaudit scan --repo OWNER/REPO --verify-pins --min-severity info -f json`.
* **Triage**: every critical and high finding, and every pin-comment mismatch, was checked by reading the workflow,
  the workflow that triggers it, the scripts it runs and, where behaviour mattered, the source of the actions
  involved (for example, how `actions/download-artifact` extracts files). Tag and branch claims were checked against
  the GitHub API.
* **Read-only**: nothing was executed, no pull requests were opened and nothing was tested against the live
  repositories.

## Results

After the fixes below, the scan reports 799 findings: 7 high, 77 medium, 349 low and 366 informational. No
critical findings. Most low and informational findings are pinning advice (AA005), plus `workflow_call` inputs
used in scripts (AA001 low: safe unless a caller passes untrusted data).

The 7 high findings, triaged:

| Finding | Verdict |
|---|---|
| Artifact poisoning (AA003) | **Likely exploitable.** Being reported privately to the maintainers; details withheld until it is fixed. |
| Pull request code checked out in a privileged `workflow_run` (AA002) | Correct, at high rather than critical: no deterministic step runs the code, but an AI agent step with shell access works on it. Whether that is safe depends on the agent's sandbox, which is outside static analysis. |
| `workflow_call` input reaching a script (AA001) | Theoretical. The workflow also accepts `workflow_call`, so a caller actaudit can't see could pass a pull request branch name from a privileged event. No workflow in the repository does. The confidence reason says so. |
| Third-party action on a branch (AA005, 4 findings) | Correct: the API confirms `stable` and `v1` are branches, not tags, in those action repositories. |

The 11 pin-comment findings (AA013) were all benign once explained. Five comments name a major version (`# v1`,
`# v2`) that has since moved on, so the pin is an older release; actaudit now recognises that and rates it low. Six
point at a commit that no longer exists in the action's repository, so the step can't run as written. That is a
broken pin, not an attack, since nobody can create a commit with a chosen SHA. None was an impostor commit.

## False positives found and fixed

| Pattern seen in real workflows | Was | Fix | Regression test |
|---|---|---|---|
| `source "${RUNNER_TEMP}/x.sh"`, `$(command -v node)`, `$(npm root -g)`, comments mentioning `.` | "runs the checked-out code": AA002 critical | Program lookups, comments, inspection-only npm commands and runner-temp files don't count | `test_program_lookups_comments_and_runner_temp_are_not_workspace_code` |
| `node -e "..."`, `python3 -c '...'` | AA003 high | Inline code is not a workspace file | `test_inline_interpreter_code_is_not_workspace_code` |
| `ls -R ./dir`, and `mv x/* .` at the end of a line (read as `. <next line>`) | AA003 high | `./x` counts only in command position; patterns stay on one line | `test_arguments_and_line_ends_are_not_mistaken_for_running_code` |
| Artifact extracted to `/tmp/...` or `../...` | AA003 high | Absolute and parent paths are outside the workspace (info) | `test_artifact_extracted_to_an_absolute_path_outside_the_workspace_is_info`, fixture `safe/artifact-outside-checkout.yml` |
| `gh run download ... \` with `--dir request` on the next line | AA003 high | Continuation lines are read; a dedicated subdirectory threatens only code run from it | `test_artifact_in_a_subdirectory_only_threatens_code_run_from_there` |
| `@v1_5` (a tag) called a branch; `@v2.x` (a branch) called a tag | Wrong severity both ways | Better name rules, medium confidence when the name doesn't say, and an API lookup with `--verify-pins` | `test_ref_names_are_classified_without_overclaiming`, `test_verify_pins_looks_up_whether_a_ref_is_a_tag_or_a_branch` |
| `# 4.1.7` (tag `v4.1.7`), `# v2.x` (a branch), `# <sha>` | AA013 "no such tag" | Comments are matched with and without `v`, as tags or branches; a SHA isn't a version | `test_pin_comments_without_v_or_naming_a_branch_are_matched`, `test_comment_version` |
| A stale major-version comment (`# v2` on an older v2 release) | AA013 medium, suggesting an impostor commit | Pins that are another release, or in the tag's history, are low | `test_pin_mismatches_are_explained` |
| A transferred repository (`facebook/react` now answers as `react/react`) calling its own workflows | AA005 high, "third-party" | `--repo` uses the canonical name | `test_fetch_repository_uses_the_canonical_name_of_a_moved_repository` |
| `uses: owner/repo/...@main` from that same repository | "Inside the third-party ..." | Labelled as this repository at that ref | `test_own_repository_fetched_by_ref_is_not_called_third_party` |

The first round of validation (0.1.0) found the `uses: $/...` self-reference syntax, `event_name == 'pull_request'
&& head.sha` guards and placeholder values such as `github-token: no-authentication`; those tests are in
`tests/test_regressions.py` too.

## A known vulnerability, reproduced

[GHSL-2024-178](https://securitylab.github.com/advisories/GHSL-2024-178_RSSHub/) is an artifact poisoning bug in
RSSHub: a `workflow_run` workflow extracted a fork's artifact into the workspace and then ran `pnpm i`, so a crafted
`package.json` ran code with a write token. actaudit reports the vulnerable workflow as AA003 high, pointing at the
`pnpm i` step. The fixed version extracts to `../artifacts-<run id>` and is reported as informational. Both are in
the fixture corpus (`vulnerable/aa003-ghsl-2024-178.yml`, `safe/artifact-outside-checkout.yml`).

## What this doesn't show

There is no ground truth for these repositories, so this measures false positives among serious findings, not
recall. A clean result for a project means actaudit found nothing, not that nothing is there. See
[limitations](../limitations.md).

## Disclosure

Findings that may be exploitable are reported privately to the project through its security policy, and are
described here only after a fix, or not at all. See [SECURITY.md](../../SECURITY.md).

## Second round: 103 projects

* **Corpus** (December 2026): the workflow and action files of 103 widely used repositories across languages and
  ecosystems: web frameworks and build tools, language toolchains, databases, infrastructure and cloud-native
  tools, machine-learning libraries and developer platforms. 2,234 workflow files, plus local actions.
* **How**: sparse, shallow clones of each repository's `.github/` directory, scanned with
  `actaudit scan DIR --min-severity info -f json`. The same clones were scanned with the previous commit to compare
  findings one by one. Nothing was executed.
* **Robustness**: no crash, no parse error and no internal rule error in any file. The whole corpus scans in about
  45 seconds on a laptop.

The first pass reported 8 critical and 187 high findings. Reading every critical finding, and every pattern behind
the high ones, turned up these false positives. Each is now a regression test in `tests/test_real_world.py`, next
to the closest pattern that must still be reported:

| Pattern | Before | Now |
|---|---|---|
| A job guarded by `head.repo.full_name == 'owner/repo'` (a literal name, not `github.repository`), possibly combined with other conditions | critical (AA002, AA001), high (AA011) | not reported / low: only branches of the repository itself get in. Guards are now read from the parsed expression, so `a \|\| guard` no longer counts as a guard. |
| `const files = ${{ steps.filter.outputs.x_files }};` with `list-files: json`, or `${{ toJSON(x) }}` used as JavaScript code | critical (AA001) | not reported: JSON is an inert JavaScript expression. The same value inside a string, a template literal or a comment is still reported. |
| `${{ toJson(github) }}` inside a quoted heredoc (`<< 'EOF'`) | high (AA001) | not reported: nothing expands there, and JSON has no raw newline to end the heredoc. Unquoted heredocs and single-quoted strings are still reported. |
| `tj-actions/changed-files` outputs like `any_changed` or `*_count`, `tj-actions/branch-names` outputs like `is_default` | high (AA001) | not reported: only outputs that hold file or branch names are attacker-controlled. |
| `git fetch origin pull/N/head:pr` with no checkout of the fetched commits | critical (AA002) | not reported: the working tree still holds the base branch. A later `git checkout`, `merge`, `reset`, `FETCH_HEAD` and so on is still reported. |
| Pull request code checked out into `path: pr`, read by a tool that runs from the base checkout | critical (AA002) | high: the PR code isn't run, but it is still input to a privileged job. Running anything inside that directory (`cd pr`, `make -C pr`, `working-directory: pr`, `./pr/...`) stays critical. |
| A maintainer permission check before the checkout (a team-membership action, `getCollaboratorPermissionLevel`) | critical (AA002) | high, with the check named as the mitigation. |
| `pull_request_target: {types: [labeled]}` calling reusable workflows that check out the PR | critical (AA002) | high: only someone with triage access can add a label. The gate is now followed through reusable-workflow calls, and one caller without it is enough to keep the finding critical. |
| A `workflow_run` workflow listening to a workflow that only runs on `push` and `workflow_dispatch` | critical (AA002), high (AA003) | not reported, when that upstream workflow is part of the scan: no fork pull request can start the run. |
| A test job that also runs for tags, with a read-only token and a cache | high (AA014) | not reported: it can't publish anything. |
| `gh pr checkout N && make` on one line | medium | critical: commands chained on the checkout line were missed. This is a missed detection, not a false positive. |

After the fixes, the same clones give **0 critical and 117 high findings**:

* 84 are actions used at a branch (`@main`, `@master`, `@stable`): correct, and the most common supply-chain risk
  in the corpus.
* 22 are file names from changed-files actions, or JSON in single quotes, reaching shell scripts in workflows that
  also run for pushes. A merged pull request can add a file whose name is a command, so these are real flows.
  Whether one is exploitable depends on what reaches the default branch, so they are reported at high, not
  critical.
* 8 are `workflow_run` workflows that download artifacts from upstream runs that do run for pull requests, and
  5 are pull request checkouts behind a maintainer gate. These need case-by-case review. Any that turn out to be
  exploitable are reported privately to the projects concerned, and no details are published here.

The remaining 2 are cache restores in release jobs.
