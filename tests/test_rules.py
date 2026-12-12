"""Tests for every rule except template injection (see test_template_injection.py)."""

from __future__ import annotations

import pytest

from actaudit.models import Severity
from actaudit.rules import Options

# --- AA002 untrusted-checkout ---------------------------------------------------


def test_pwn_request_is_critical(repo):
    repo.workflow("""
        on: pull_request_target
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/checkout@v4
                with:
                  ref: ${{ github.event.pull_request.head.sha }}
              - run: npm install
    """)
    [finding] = repo.findings("AA002")
    assert finding.severity is Severity.CRITICAL
    assert finding.location.line == 8
    assert any("npm install" in d for d in finding.details)


def test_checkout_without_execution_is_high(repo):
    repo.workflow("""
        on: pull_request_target
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/checkout@v4
                with:
                  ref: refs/pull/${{ github.event.pull_request.number }}/merge
              - uses: actions/upload-artifact@v4
                with: {name: x, path: out/}
    """)
    [finding] = repo.findings("AA002")
    assert finding.severity is Severity.HIGH


def test_checkout_via_env_and_shell(repo):
    repo.workflow("""
        on: issue_comment
        jobs:
          a:
            runs-on: ubuntu-latest
            env:
              HEAD: ${{ github.event.pull_request.head.ref }}
            steps:
              - run: |
                  git fetch origin "$HEAD"
                  git checkout FETCH_HEAD
                  ./build.sh
          b:
            runs-on: ubuntu-latest
            steps:
              - run: gh pr checkout ${{ github.event.issue.number }}
              - run: make
    """)
    found = repo.findings("AA002")
    assert sorted(f.location.line for f in found) == [9, 15]
    assert all(f.severity is Severity.CRITICAL for f in found)


def test_checkout_is_fine_for_pull_request_and_same_repo(repo):
    repo.workflow("""
        on: pull_request
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/checkout@v4
                with: {ref: "${{ github.event.pull_request.head.sha }}"}
              - run: make
    """, name="pr.yml")
    repo.workflow("""
        on: pull_request_target
        jobs:
          a:
            runs-on: ubuntu-latest
            if: github.event.pull_request.head.repo.full_name == github.repository
            steps:
              - uses: actions/checkout@v4
                with: {ref: "${{ github.event.pull_request.head.sha }}"}
              - run: make
    """, name="same-repo.yml")
    assert repo.findings("AA002") == []


def test_label_gate_lowers_severity(repo):
    repo.workflow("""
        on: pull_request_target
        jobs:
          a:
            runs-on: ubuntu-latest
            if: contains(github.event.pull_request.labels.*.name, 'safe to test')
            steps:
              - uses: actions/checkout@v4
                with: {ref: "${{ github.event.pull_request.head.sha }}"}
              - run: make
    """)
    [finding] = repo.findings("AA002")
    assert finding.severity is Severity.HIGH
    assert any("label" in d for d in finding.details)


# --- AA003 artifact-poisoning ----------------------------------------------------


def test_workflow_run_artifacts(repo):
    repo.workflow("""
        on:
          workflow_run: {workflows: [Build], types: [completed]}
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/download-artifact@v4
                with: {name: x, run-id: "${{ github.event.workflow_run.id }}"}
              - uses: dawidd6/action-download-artifact@v6
                with: {path: "${{ runner.temp }}/x"}
              - run: gh run download ${{ github.event.workflow_run.id }}
    """)
    found = {f.location.line: f.severity for f in repo.findings("AA003")}
    assert found == {7: Severity.MEDIUM, 9: Severity.INFO, 11: Severity.MEDIUM}  # no workspace code runs


def test_artifacts_outside_workflow_run_are_ignored(repo):
    repo.workflow("""
        on: push
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/download-artifact@v4
                with: {name: x, run-id: "123"}
    """)
    assert repo.findings("AA003") == []


# --- AA004 env-injection ---------------------------------------------------------


def test_tainted_shell_variable_written_to_github_env(repo):
    repo.workflow("""
        on: pull_request_target
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - env:
                  BRANCH: ${{ github.head_ref }}
                run: |
                  echo "Building"
                  echo "BRANCH=$BRANCH" >> "$GITHUB_ENV"
                  echo "SHA=$GITHUB_SHA" >> "$GITHUB_ENV"
    """)
    [finding] = repo.findings("AA004")
    assert finding.location.line == 10
    assert finding.severity is Severity.CRITICAL


def test_dangerous_variable_and_unsecure_commands(repo):
    repo.workflow("""
        on: issues
        env:
          ACTIONS_ALLOW_UNSECURE_COMMANDS: true
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - run: node index.js
                env:
                  NODE_OPTIONS: ${{ github.event.issue.body }}
                  NODE_ENV: ${{ github.event.issue.title }}
    """)
    found = {f.location.line: f for f in repo.findings("AA004")}
    assert set(found) == {3, 10}
    assert found[10].severity is Severity.CRITICAL


# --- AA005 unpinned-uses ---------------------------------------------------------


def test_pinning_levels(repo):
    repo.workflow("""
        on: push
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/checkout@v4
              - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
              - uses: someone/action@v1.2.3
              - uses: someone/action@main
              - uses: someone/action@3d3c42e
              - uses: tj-actions/changed-files@v45
              - uses: docker://alpine:3.20
              - uses: docker://alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
              - uses: ./local-action
          b:
            uses: org/repo/.github/workflows/x.yml@develop
    """)
    found = {f.location.line: f.severity for f in repo.findings("AA005")}
    assert found == {
        6: Severity.INFO,
        8: Severity.MEDIUM,
        9: Severity.HIGH,
        10: Severity.MEDIUM,
        11: Severity.HIGH,
        12: Severity.MEDIUM,
        16: Severity.HIGH,
    }


def test_trusted_owner(repo):
    repo.workflow("""
        on: push
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - uses: my-org/action@v1
    """)
    [finding] = repo.findings("AA005", options=Options(trusted_owners=frozenset({"my-org"})))
    assert finding.severity is Severity.INFO


# --- AA006 excessive-permissions -------------------------------------------------


def test_write_all_and_missing_permissions(repo):
    repo.workflow("""
        on: issue_comment
        jobs:
          a:
            runs-on: ubuntu-latest
            permissions: write-all
            steps: [{run: echo}]
          b:
            runs-on: ubuntu-latest
            steps: [{run: echo}]
    """)
    found = {f.location.line: f.severity for f in repo.findings("AA006")}
    assert found == {5: Severity.HIGH, 7: Severity.MEDIUM}


def test_permissions_present_or_reusable(repo):
    repo.workflow("""
        on: push
        permissions: {}
        jobs:
          a: {runs-on: ubuntu-latest, steps: [{run: echo}]}
    """, name="ok.yml")
    repo.workflow("""
        on: workflow_call
        jobs:
          a: {runs-on: ubuntu-latest, steps: [{run: echo}]}
    """, name="reusable.yml")
    assert repo.findings("AA006") == []


def test_missing_permissions_on_push_is_low(repo):
    repo.workflow("""
        on: push
        jobs:
          a: {runs-on: ubuntu-latest, steps: [{run: echo}]}
    """)
    [finding] = repo.findings("AA006")
    assert finding.severity is Severity.LOW


# --- AA007 secrets-exposure ------------------------------------------------------


def test_secrets_exposure(repo):
    repo.workflow("""
        on: push
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - run: echo '${{ toJSON(secrets) }}'
              - run: deploy
                env:
                  TOKEN: ${{ secrets[format('TOKEN_{0}', github.ref_name)] }}
                  OK: ${{ secrets['NAMED'] }}
          b:
            uses: other/repo/.github/workflows/x.yml@0123456789abcdef0123456789abcdef01234567
            secrets: inherit
          c:
            uses: ./.github/workflows/local.yml
            secrets: inherit
    """)
    found = {f.location.line: f.severity for f in repo.findings("AA007")}
    assert found == {6: Severity.HIGH, 9: Severity.MEDIUM, 13: Severity.MEDIUM}


# --- AA008 self-hosted-runner ----------------------------------------------------


@pytest.mark.parametrize(
    "runs_on",
    ["self-hosted", "[self-hosted, linux]", "{group: gpu, labels: [self-hosted]}"],
)
def test_self_hosted_on_pull_request(repo, runs_on):
    repo.workflow(f"""
        on: pull_request
        jobs:
          a:
            runs-on: {runs_on}
            steps: [{{run: make}}]
    """)
    [finding] = repo.findings("AA008")
    assert finding.severity is Severity.MEDIUM


def test_self_hosted_via_matrix_and_on_push(repo):
    repo.workflow("""
        on: pull_request
        jobs:
          a:
            strategy:
              matrix:
                os: [ubuntu-latest, self-hosted]
            runs-on: ${{ matrix.os }}
            steps: [{run: make}]
    """, name="matrix.yml")
    repo.workflow("""
        on: push
        jobs:
          a:
            runs-on: self-hosted
            steps: [{run: make}]
    """, name="push.yml")
    [finding] = repo.findings("AA008")
    assert finding.location.path.endswith("matrix.yml")


# --- AA009 credential-persistence ------------------------------------------------


@pytest.mark.parametrize(
    ("upload", "expected"),
    [
        ("actions/upload-artifact@v3\n    with: {name: w, path: .}", Severity.HIGH),
        ("actions/upload-artifact@v4.3.6\n    with: {name: w, path: ./}", Severity.HIGH),
        ("actions/upload-artifact@v4\n    with: {name: w, path: '.', include-hidden-files: true}", Severity.HIGH),
        ("actions/upload-artifact@0123456789abcdef0123456789abcdef01234567\n    with: {name: w, path: .}",
         Severity.MEDIUM),
        ("actions/upload-artifact@v4\n    with: {name: w, path: .}", None),
        ("actions/upload-artifact@v3\n    with: {name: w, path: dist/}", None),
    ],
)
def test_artipacked(repo, upload, expected):
    repo.workflow(f"""
        on: push
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/checkout@v4
              - uses: {upload}
    """.replace("\n    with", "\n                with"))
    found = repo.findings("AA009")
    assert [f.severity for f in found] == ([expected] if expected else [])


def test_artipacked_not_reported_without_persisted_credentials(repo):
    repo.workflow("""
        on: push
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/checkout@v4
                with: {persist-credentials: false}
              - uses: actions/upload-artifact@v3
                with: {name: w, path: .}
    """)
    assert repo.findings("AA009") == []


# --- AA010 hardcoded-secret ------------------------------------------------------


def test_hardcoded_tokens(repo):
    github_token = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"  # built at runtime: not a real token
    repo.workflow(f"""
        on: push
        jobs:
          a:
            runs-on: ubuntu-latest
            container:
              image: registry.example.com/app
              credentials:
                username: deploy
                password: hunter2hunter2
            steps:
              - run: |
                  curl -H "Authorization: token {github_token}" https://api.github.com/user
              - run: deploy
                env:
                  API_KEY: sk-live-0123456789
                  OK_TOKEN: ${{{{ secrets.TOKEN }}}}
                  CACHE_KEY_PREFIX: linux-build-cache
    """)
    found = {f.location.line: f for f in repo.findings("AA010")}
    assert set(found) == {9, 12, 15}
    assert found[12].severity is Severity.HIGH and github_token not in found[12].message
    assert found[9].severity is Severity.HIGH
    assert found[15].severity is Severity.MEDIUM


# --- AA011 spoofable-bot-check ---------------------------------------------------


def test_spoofable_bot_check(repo):
    repo.workflow("""
        on: pull_request_target
        jobs:
          a:
            runs-on: ubuntu-latest
            if: ${{ github.actor == 'dependabot[bot]' }}
            steps:
              - if: startsWith(github.triggering_actor, 'renovate')
                run: echo
              - if: github.event.pull_request.user.login == 'dependabot[bot]'
                run: echo
    """)
    found = sorted(f.location.line for f in repo.findings("AA011"))
    assert found == [5]


def test_bot_check_on_pull_request_is_ignored(repo):
    repo.workflow("""
        on: pull_request
        jobs:
          a:
            runs-on: ubuntu-latest
            if: github.actor == 'dependabot[bot]'
            steps: [{run: echo}]
    """)
    assert repo.findings("AA011") == []
