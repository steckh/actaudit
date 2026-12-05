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
