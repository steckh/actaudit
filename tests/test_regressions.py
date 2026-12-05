"""Regression tests for false positives and gaps found by scanning real repositories."""

from __future__ import annotations

from actaudit.models import Severity


def test_self_repository_uses_is_local(repo):
    # `uses: $/...` (GitHub, July 2026) is this repository at the running commit, like `./...`
    repo.workflow("""
        on: pull_request_target
        jobs:
          call:
            uses: $/.github/workflows/callee.yml
            with:
              title: ${{ github.event.pull_request.title }}
    """, name="caller.yml")
    repo.workflow("""
        on:
          workflow_call:
            inputs:
              title: {type: string}
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - run: echo "${{ inputs.title }}"
    """, name="callee.yml")
    found = repo.findings()
    assert not any(f.rule_id == "AA005" for f in found)
    [injection] = [f for f in found if f.rule_id == "AA001"]
    assert injection.severity is Severity.CRITICAL


def test_event_name_guard_makes_head_checkout_safe(repo):
    repo.workflow("""
        on: [pull_request, pull_request_target]
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/checkout@v4
                with:
                  ref: ${{ github.event_name == 'pull_request' && github.event.pull_request.head.sha || github.sha }}
              - run: make
    """)
    assert repo.findings("AA002") == []


def test_git_commands_after_fetch_are_not_execution(repo):
    repo.workflow("""
        on: pull_request_target
        jobs:
          a:
            runs-on: ubuntu-latest
            env:
              HEAD_SHA: ${{ github.event.pull_request.head.sha }}
            steps:
              - run: |
                  git fetch --depth=1 origin "$HEAD_SHA" \\
                    --no-tags
                  git checkout --detach FETCH_HEAD
                  echo "fetched"
                  CHANGED=$(git diff --name-only HEAD~1)
    """)
    [finding] = repo.findings("AA002")
    assert finding.severity is Severity.HIGH  # checked out, but nothing executes it


def test_placeholder_values_are_not_secrets(repo):
    repo.workflow("""
        on: push
        jobs:
          a:
            runs-on: ubuntu-latest
            services:
              db:
                image: mysql
                env:
                  MYSQL_ROOT_PASSWORD: password
            steps:
              - uses: some/action@0123456789abcdef0123456789abcdef01234567
                with:
                  github-token: no-authentication
    """)
    assert repo.findings("AA010") == []


def test_unknown_github_env_names_do_not_taint_every_variable(repo):
    repo.workflow("""
        on:
          workflow_dispatch:
            inputs:
              name: {type: string}
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - run: cat settings.env >> "$GITHUB_ENV"
                env:
                  NAME: ${{ inputs.name }}
              - run: |
                  container="build-$RUNNER_OS"
                  echo "CONTAINER=${container}" >> "$GITHUB_ENV"
    """)
    assert repo.findings("AA004") == []


def test_own_organization_is_trusted_for_pinning(repo):
    (repo.root / ".git").mkdir()
    (repo.root / ".git" / "config").write_text(
        '[core]\n\tbare = false\n[remote "origin"]\n\turl = git@github.com:my-org/my-repo.git\n', encoding="utf-8"
    )
    repo.workflow("""
        on: push
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - uses: my-org/shared/.github/actions/setup@main
              - uses: other-org/tool@main
    """)
    found = {f.location.line: f.severity for f in repo.findings("AA005")}
    assert found == {6: Severity.LOW, 7: Severity.HIGH}


def test_artifact_without_later_execution_is_medium(repo):
    repo.workflow("""
        on:
          workflow_run: {workflows: [CI], types: [completed]}
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/download-artifact@v4
                with: {name: report, run-id: "${{ github.event.workflow_run.id }}"}
              - uses: actions/github-script@v7
                with:
                  script: console.log(require('fs').readFileSync('report.txt', 'utf8'))
    """)
    [finding] = repo.findings("AA003")
    assert finding.severity is Severity.MEDIUM


def test_artifact_poisoning_needs_workspace_code_for_high(repo):
    repo.workflow("""
        on:
          workflow_run: {workflows: [CI], types: [completed]}
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/download-artifact@v4
                with: {name: report, run-id: "${{ github.event.workflow_run.id }}"}
              - run: bash "$RUNNER_TEMP/tools/setup.sh" && echo done
          b:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/download-artifact@v4
                with: {name: report, run-id: "${{ github.event.workflow_run.id }}"}
              - run: npm ci && node scripts/comment.js
    """)
    found = {f.location.line: f.severity for f in repo.findings("AA003")}
    assert found == {7: Severity.MEDIUM, 13: Severity.HIGH}


def test_artifact_extracted_to_an_absolute_path_outside_the_workspace_is_info(repo):
    repo.workflow("""
        on:
          workflow_run: {workflows: [CI], types: [completed]}
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/download-artifact@v4
                with: {name: results, path: /tmp/results, run-id: "${{ github.event.workflow_run.id }}"}
              - run: npm ci && npm test
          b:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/download-artifact@v4
                with:
                  name: results
                  path: ${{ github.workspace }}
                  run-id: ${{ github.event.workflow_run.id }}
              - run: npm ci && npm test
    """)
    found = {f.location.line: f.severity for f in repo.findings("AA003")}
    assert found == {7: Severity.INFO, 13: Severity.HIGH}


def test_artifact_in_a_subdirectory_only_threatens_code_run_from_there(repo):
    # A dedicated directory can't replace package.json or scripts elsewhere in the checkout. Real case: a hardened
    # review workflow downloading with `gh run download ... --dir request` on a continuation line.
    repo.workflow("""
        on:
          workflow_run: {workflows: [CI], types: [completed]}
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - run: |
                  gh run download "$RUN_ID" --repo "$REPO" \\
                    --name request --dir request
              - run: python3 scripts/review/fetch.py --out comments.json
          b:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/download-artifact@v4
                with: {name: site, path: "${{ github.workspace }}/site", run-id: "${{ github.event.workflow_run.id }}"}
              - run: bash site/deploy.sh
          c:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/download-artifact@v4
                with: {name: deps, path: node_modules, run-id: "${{ github.event.workflow_run.id }}"}
              - run: npm test
    """)
    found = {f.location.line: f.severity for f in repo.findings("AA003")}
    assert found == {8: Severity.MEDIUM, 14: Severity.HIGH, 20: Severity.HIGH}


def test_arguments_and_line_ends_are_not_mistaken_for_running_code(repo):
    # Real cases: `ls -R ./artifacts` and `mv x/* .` at the end of a line (read as `. <next line>`).
    repo.workflow("""
        on:
          workflow_run: {workflows: [CI], types: [completed]}
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/download-artifact@v4
                with: {run-id: "${{ github.event.workflow_run.id }}"}
              - run: |
                  mv requisites-*/* .
                  ls
                  ls -R ./docker-builds-artifacts
                  cat ./docker-builds-artifacts/*txt >> "$GITHUB_OUTPUT"
    """)
    [finding] = repo.findings("AA003")
    assert finding.severity is Severity.MEDIUM


def test_inline_interpreter_code_is_not_workspace_code(repo):
    repo.workflow("""
        on:
          workflow_run: {workflows: [CI], types: [completed]}
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/download-artifact@v4
                with: {name: results, run-id: "${{ github.event.workflow_run.id }}"}
              - run: node -e "console.log(require('node:fs').readFileSync('/tmp/x', 'utf8'))"
              - run: python3 -c 'print(1)'
    """)
    [finding] = repo.findings("AA003")
    assert finding.severity is Severity.MEDIUM


def test_program_lookups_comments_and_runner_temp_are_not_workspace_code(repo):
    # From a generated agent workflow: none of these later steps runs the checked-out code.
    repo.workflow("""
        on: pull_request_target
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/checkout@v4
                with: {ref: "${{ github.event.pull_request.head.sha }}"}
              - run: |
                  # compare with the base branch, as in `git show dev:<path>`.
                  git fetch --depth=1 origin refs/heads/dev
              - run: |
                  source "${RUNNER_TEMP}/tools/resolve.sh"
                  NODE=$(which node 2>/dev/null || command -v node 2>/dev/null || echo node)
                  ROOT="$(npm root -g 2>/dev/null || true)"
                  type -P bash
    """)
    [finding] = repo.findings("AA002")
    assert finding.severity is Severity.HIGH


def test_sourcing_a_workspace_file_after_checkout_is_critical(repo):
    repo.workflow("""
        on: pull_request_target
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/checkout@v4
                with: {ref: "${{ github.event.pull_request.head.sha }}"}
              - run: source "$GITHUB_WORKSPACE/scripts/env.sh"
    """)
    [finding] = repo.findings("AA002")
    assert finding.severity is Severity.CRITICAL


def test_local_uses_cannot_reach_outside_the_repository(tmp_path):
    """`uses: ./../x` must not make actaudit read files outside the scanned repository."""
    from actaudit.analysis import resolve_local
    from actaudit.yamlio import Document

    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "action.yml").write_text("runs: {using: composite, steps: []}\n", encoding="utf-8")
    root = tmp_path / "repo"
    (root / ".github" / "actions" / "ok").mkdir(parents=True)
    (root / ".github" / "actions" / "ok" / "action.yml").write_text("runs: {using: composite, steps: []}\n",
                                                                     encoding="utf-8")
    doc = Document(root / ".github" / "workflows" / "wf.yml", "wf.yml", "workflow", {}, [], root)
    assert resolve_local(doc, "./../outside") is None
    assert resolve_local(doc, "./.github/actions/../../../outside") is None
    assert resolve_local(doc, "./.github/actions/ok") == (root / ".github" / "actions" / "ok" / "action.yml").resolve()


def test_ref_names_are_classified_without_overclaiming(repo):
    from actaudit.models import Confidence
    from actaudit.rules.unpinned_uses import ref_name_kind

    assert [ref_name_kind(r) for r in ("v4", "v1.2.3", "1.0.0-rc.1", "v1_5")] == ["tag"] * 4
    assert [ref_name_kind(r) for r in ("main", "v2.x", "release/v1", "1.x")] == ["branch"] * 4
    assert ref_name_kind("stable-branch") is None
    repo.workflow("""
        on: push
        jobs:
          t:
            runs-on: ubuntu-latest
            steps:
              - uses: acme/a@v1_5
              - uses: acme/b@v2.x
              - uses: acme/c@stable-branch
    """)
    found = {f.location.line: f for f in repo.findings("AA005")}
    assert (found[6].severity, found[6].confidence) == (Severity.MEDIUM, Confidence.HIGH)
    assert (found[7].severity, found[7].confidence) == (Severity.HIGH, Confidence.HIGH)
    assert (found[8].severity, found[8].confidence) == (Severity.HIGH, Confidence.MEDIUM)
    assert "probably a branch" in found[8].message and "--verify-pins" in found[8].confidence_reason
    assert "v7.0.1" not in found[6].hint and found[6].hint.endswith("`acme/a@<sha> # v1_5`.")
