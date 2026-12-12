"""AA014 cache poisoning (and its cross-file escalation) and AA015 remote script execution."""

from __future__ import annotations

import pytest

from actaudit.models import Category, Confidence, Severity
from actaudit.rules.remote_script import remote_executions

# --- AA015: which shell lines count as "download and execute" -------------------------------------------------


@pytest.mark.parametrize("line", [
    "curl -fsSL https://get.example.com | bash",
    "curl -sSL https://get.example.com/install.sh | sudo -E bash -s -- --yes",
    "wget -qO- https://get.example.com | sh",
    "curl https://x.example.com/setup.py | python3",
    "bash <(curl -s https://x.example.com/i.sh)",
    "eval \"$(curl -fsSL https://x.example.com/env)\"",
    "iwr https://x.example.com/install.ps1 -useb | iex",
    "iex (iwr https://x.example.com/install.ps1 -useb)",
    "set -e && curl -fsSL 'https://get.example.com' | bash",
    "if true; then curl -s https://x.example.com | sh; fi",
    "Invoke-RestMethod https://x.example.com/i.ps1 | Invoke-Expression",
])
def test_remote_execution_patterns(line):
    assert [command for _, command, _ in remote_executions(line)] == [line]


@pytest.mark.parametrize("line", [
    "curl -fsSLo install.sh https://get.example.com/install.sh",
    "curl -s https://api.example.com/data | jq .version",
    "curl -s https://api.example.com/data | shasum -a 256",
    "# curl https://get.example.com | bash",
    "echo 'curl | bash is dangerous'",
    "echo \"never run curl | sh\"",
    "grep -c curl install.log | sh-lint",
    "cat local.sh | bash",
    "curl -fsSL https://x.example.com/a.tgz | tar xz",
])
def test_not_remote_execution(line):
    assert list(remote_executions(line)) == []


def test_scheme_is_reported():
    [(_, _, https)] = remote_executions("curl https://a.example.com | sh")
    [(_, _, http)] = remote_executions("curl http://a.example.com | sh")
    [(_, _, unknown)] = remote_executions("curl \"$URL\" | sh")
    assert (https, http, unknown) == ("https", "http", None)


def test_remote_script_severity_and_location(repo):
    repo.workflow("""
        on: push
        jobs:
          t:
            runs-on: ubuntu-latest
            steps:
              - run: |
                  set -e
                  curl -fsSL https://get.example.com | bash
                  curl http://plain.example.com/x.sh | sh
    """)
    found = sorted(repo.findings("AA015"), key=lambda f: f.location.line)
    assert [(f.location.line, f.severity) for f in found] == [(8, Severity.LOW), (9, Severity.HIGH)]
    assert found[1].details == ["command: curl http://plain.example.com/x.sh | sh"]


# --- AA014: cache restores in release jobs ---------------------------------------------------------------------

RELEASE = """
    on:
      release:
        types: [published]
    jobs:
      publish:
        runs-on: ubuntu-latest
        steps:
          - uses: actions/setup-node@v5
            with:
              cache: {cache}
          - run: npm publish
"""


def test_release_job_restoring_a_cache(repo):
    repo.workflow(RELEASE.format(cache="npm"), name="release.yml")
    [finding] = release_findings(repo)
    assert finding.severity is Severity.MEDIUM and finding.confidence is Confidence.MEDIUM
    assert finding.category is Category.CONFIGURATION
    assert finding.location.line == 8
    assert "`npm publish`" in finding.message


@pytest.mark.parametrize("cache", ["''", "false"])
def test_cache_input_turned_off(repo, cache):
    repo.workflow(RELEASE.format(cache=cache), name="release.yml")
    assert repo.findings("AA014") == []


@pytest.mark.parametrize(("with_", "expected"), [
    ("", 1),  # setup-go caches by default
    ("with:\n                  cache: false", 0),
])
def test_setup_go_caches_by_default(repo, with_, expected):
    repo.workflow(f"""
        on:
          push:
            tags: ["v*"]
        jobs:
          build:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/setup-go@v6
                {with_}
              - run: go build ./...
    """, name="release.yml")
    assert len(repo.findings("AA014")) == expected


def test_ci_job_with_a_cache_is_not_reported(repo):
    repo.workflow("""
        on: [push, pull_request]
        jobs:
          test:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/cache@v4
                with:
                  path: ~/.cache
                  key: deps
              - run: make test
    """)
    assert repo.findings("AA014") == []


def release_findings(repo):
    return [f for f in repo.findings("AA014") if f.location.path.endswith("release.yml")]


PR_TARGET_BUILD = """
    on: pull_request_target
    cache-mode: write
    jobs:
      preview:
        runs-on: ubuntu-latest
        steps:
          - uses: actions/checkout@v5
            with:
              ref: ${{ github.event.pull_request.head.sha }}
          - run: npm install && npm run build
"""


def test_escalated_when_an_outsider_can_run_code_on_the_default_branch(repo):
    repo.workflow(RELEASE.format(cache="npm"), name="release.yml")
    repo.workflow(PR_TARGET_BUILD, name="preview.yml")
    [finding] = release_findings(repo)
    assert finding.severity is Severity.HIGH and finding.confidence is Confidence.HIGH
    assert finding.category is Category.DATA_FLOW
    assert any(d.startswith("entry point: AA002 untrusted-checkout at .github/workflows/preview.yml:") for d in
               finding.details)
    assert finding.flow[-2:] == ["GitHub Actions cache (default branch scope)",
                                 "restored by this release job (line 8)"]


def test_not_escalated_when_the_entry_point_is_suppressed(repo):
    repo.workflow(RELEASE.format(cache="npm"), name="release.yml")
    repo.workflow(PR_TARGET_BUILD.replace(
        "ref: ${{ github.event.pull_request.head.sha }}",
        "ref: ${{ github.event.pull_request.head.sha }}  # actaudit: ignore[AA002]",
    ).replace("npm run build", "npm run build  # actaudit: ignore[AA002]"), name="preview.yml")
    [finding] = release_findings(repo)
    assert finding.severity is Severity.MEDIUM


def test_not_escalated_by_a_lesser_finding(repo):
    repo.workflow(RELEASE.format(cache="npm"), name="release.yml")
    repo.workflow("""
        on: workflow_dispatch
        jobs:
          t:
            runs-on: ubuntu-latest
            steps:
              - run: echo "${{ inputs.name }}"
    """, name="manual.yml")
    [finding] = release_findings(repo)
    assert finding.severity is Severity.MEDIUM


def test_read_only_cache_is_not_an_entry_point(repo):
    # github.com gives pull_request_target runs a read-only cache unless `cache-mode:` says otherwise.
    repo.workflow(RELEASE.format(cache="npm"), name="release.yml")
    repo.workflow(PR_TARGET_BUILD.replace("    cache-mode: write\n", ""), name="preview.yml")
    [finding] = release_findings(repo)
    assert finding.severity is Severity.MEDIUM


def test_job_level_cache_mode_overrides_the_workflow(repo):
    repo.workflow(RELEASE.format(cache="npm"), name="release.yml")
    repo.workflow(PR_TARGET_BUILD.replace("    cache-mode: write\n", "").replace(
        "runs-on: ubuntu-latest", "runs-on: ubuntu-latest\n        cache-mode: write"), name="preview.yml")
    [finding] = release_findings(repo)
    assert finding.severity is Severity.HIGH


@pytest.mark.parametrize("mode", ["none", "write-only"])
def test_release_job_that_never_restores(repo, mode):
    release = RELEASE.format(cache="npm").replace("    jobs:", f"    cache-mode: {mode}\n    jobs:", 1)
    repo.workflow(release, name="release.yml")
    assert repo.findings("AA014") == []


def test_cache_write_mode_for_untrusted_events(repo):
    repo.workflow(PR_TARGET_BUILD, name="preview.yml")
    [finding] = repo.findings("AA014")
    assert finding.severity is Severity.MEDIUM
    assert finding.location.line == 2
    assert "`pull_request_target`" in finding.message


def test_cache_write_mode_for_trusted_events_is_fine(repo):
    repo.workflow(PR_TARGET_BUILD.replace("on: pull_request_target", "on: push"), name="preview.yml")
    assert repo.findings("AA014") == []


def test_cache_write_mode_for_own_branches_only(repo):
    repo.workflow(PR_TARGET_BUILD.replace(
        "runs-on: ubuntu-latest", "if: github.event.pull_request.head.repo.full_name == github.repository\n"
        "        runs-on: ubuntu-latest"), name="preview.yml")
    assert repo.findings("AA014") == []
