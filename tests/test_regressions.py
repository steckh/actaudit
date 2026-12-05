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
