"""False positives found by scanning the workflows of about 100 popular repositories, reduced to small cases.

Each test pairs the safe pattern with the closest unsafe one, so a fix can't simply stop looking.
"""

from __future__ import annotations

import pytest

from actaudit.expressions import find_expressions
from actaudit.guards import same_repo_guard
from actaudit.jscontext import CODE, COMMENT, STRING, TEMPLATE, js_contexts
from actaudit.models import Severity

# --- where an expression sits in JavaScript --------------------------------------


@pytest.mark.parametrize(("script", "expected"), [
    ("const a = ${{ x }};", [CODE]),
    ("const a = '${{ x }}';", [STRING]),
    ('const a = "it\\"s ${{ x }}";', [STRING]),
    ("const a = `pre ${{ x }}`;", [TEMPLATE]),
    ("const a = `${ f(${{ x }}) }`;", [CODE]),  # inside `${ }` of a template literal
    ("const a = `${ {k: 1}[${{ x }}] }`; b(${{ y }})", [CODE, CODE]),
    ("// note ${{ x }}\nrun(${{ y }})", [COMMENT, CODE]),
    ("/* ${{ x }} */ run('${{ y }}')", [COMMENT, STRING]),
    ("const s = 'broken\nrun(${{ x }})", [CODE]),  # an unterminated string ends at the newline
    ("const o = { a: '}' }; f(${{ x }})", [CODE]),
])
def test_js_contexts(script, expected):
    assert js_contexts(script, find_expressions(script)) == expected


def _github_script(script: str, extra: str = "") -> str:
    body = "\n".join("                    " + line for line in script.splitlines())
    return f"""
        on: pull_request_target
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:{extra}
              - uses: actions/github-script@v7
                with:
                  script: |
{body}
    """


def test_json_as_javascript_code_is_inert(repo):
    repo.workflow(_github_script("const t = ${{ toJSON(github.event.pull_request.title) }};\nconsole.log(t);"))
    assert repo.findings("AA001") == []


@pytest.mark.parametrize("script", [
    "console.log('${{ toJSON(github.event.pull_request.title) }}');",  # the JSON's own quotes end the string
    "console.log(`${{ toJSON(github.event.pull_request.title) }}`);",
    "// ${{ toJSON(github.event.pull_request.title) }}",  # a newline in the value ends the comment
    "const t = ${{ github.event.pull_request.title }};",  # not JSON-encoded
])
def test_json_outside_code_is_still_reported(repo, script):
    repo.workflow(_github_script(script))
    [finding] = repo.findings("AA001")
    assert finding.severity is Severity.CRITICAL


@pytest.mark.parametrize(("list_files", "reported"), [("json", False), ("csv", True), ("shell", True)])
def test_paths_filter_file_list_as_javascript(repo, list_files, reported):
    repo.workflow(_github_script("const files = ${{ steps.f.outputs.docs_files }};", extra=f"""
              - id: f
                uses: dorny/paths-filter@v3
                with:
                  list-files: {list_files}
                  filters: "docs: ['docs/**']\""""))
    assert bool(repo.findings("AA001")) is reported


# --- action outputs that carry no attacker text -------------------------------------


@pytest.mark.parametrize(("action", "output", "reported"), [
    ("tj-actions/changed-files", "any_changed", False),
    ("tj-actions/changed-files", "all_changed_files_count", False),
    ("tj-actions/changed-files", "all_changed_files", True),
    ("tj-actions/changed-files", "modified_files", True),
    ("tj-actions/branch-names", "is_default", False),
    ("tj-actions/branch-names", "current_branch", True),
    ("tj-actions/branch-names", "head_ref_branch", True),
])
def test_only_name_outputs_are_tainted(repo, action, output, reported):
    repo.workflow(f"""
        on: pull_request_target
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - id: c
                uses: {action}@v45
              - run: echo "${{{{ steps.c.outputs.{output} }}}}"
    """)
    assert bool(repo.findings("AA001")) is reported


# --- JSON in a quoted heredoc ------------------------------------------------------


def test_json_in_quoted_heredoc_is_inert(repo):
    repo.workflow("""
        on: pull_request_target
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - run: |
                  cat > ctx.json << 'END'
                  ${{ toJson(github) }}
                  END
                  cat > ctx2.json << END
                  ${{ toJson(github) }}
                  END
                  cat > title.txt << 'END'
                  ${{ github.event.pull_request.title }}
                  END
    """)
    # The unquoted heredoc expands `$(...)` inside the JSON; a raw title can contain a line `END`.
    assert sorted(f.location.line for f in repo.findings("AA001")) == [11, 14]


def test_quoted_heredoc_in_powershell_is_not_trusted(repo):
    repo.workflow("""
        on: pull_request_target
        jobs:
          a:
            runs-on: windows-latest
            steps:
              - shell: pwsh
                run: |
                  cat > ctx.json << 'END'
                  ${{ toJson(github) }}
                  END
    """)
    assert len(repo.findings("AA001")) == 1


# --- same-repository guards -------------------------------------------------------


@pytest.mark.parametrize(("condition", "guarded"), [
    ("github.event.pull_request.head.repo.full_name == github.repository", True),
    ("github.repository == github.event.pull_request.head.repo.full_name", True),
    ("${{ github.event.pull_request.head.repo.full_name == 'octo/repo' }}", True),
    ("github.actor == 'dependabot[bot]' && github.event.pull_request.head.repo.full_name == 'octo/repo'", True),
    ("github.event.workflow_run.head_repository.full_name == github.repository", True),
    ("!github.event.pull_request.head.repo.fork", True),
    ("github.event.pull_request.head.repo.fork == false", True),
    # The workflow only runs on pull_request_target, so the `push` branch of the `||` never applies.
    ("github.event_name == 'push' || github.event.pull_request.head.repo.full_name == github.repository", True),
    ("github.event_name != 'pull_request_target' || github.event.pull_request.head.repo.fork == false", True),
    # Either side of `||` may hold alone, so neither guards anything.
    ("github.event_name == 'pull_request_target' || github.event.pull_request.head.repo.fork == false", False),
    ("github.actor == 'octocat' || github.event.pull_request.head.repo.full_name == github.repository", False),
    ("github.event.pull_request.head.repo.full_name != github.repository", False),
    ("github.event.pull_request.head.repo.full_name == 'not a repo name'", True),  # never true for a fork
    ("github.event.pull_request.user.login == 'dependabot[bot]'", True),  # Dependabot's PRs come from own branches
    ("github.actor == 'dependabot[bot]'", False),  # the actor isn't the PR's author
    ("github.event.pull_request.merged", False),  # a maintainer merged it, but it may be an outsider's PR
    ("!contains(github.event.pull_request.head.repo.full_name, '/')", False),
    ("github.repository == 'octo/repo'", False),  # only stops the workflow running in forks
    ("contains(github.event.pull_request.labels.*.name, 'safe')", False),
])
def test_same_repo_guard(condition, guarded):
    assert same_repo_guard(condition, triggers=frozenset({"pull_request_target"})) is guarded


def test_fork_flag_only_guards_pull_request_events():
    # For `issue_comment` there is no pull_request in the payload: `!null` and `null == false` are both true.
    mixed = frozenset({"pull_request_target", "issue_comment"})
    assert not same_repo_guard("!github.event.pull_request.head.repo.fork", triggers=mixed)
    assert not same_repo_guard("github.event.pull_request.head.repo.fork == false", triggers=None)
    assert same_repo_guard("github.event.pull_request.head.repo.full_name == github.repository", triggers=mixed)


_SAME_REPO_JOB = """
    on:
      pull_request_target:
        types: [opened, synchronize]
    permissions:
      contents: write
    jobs:
      tidy:
        if: github.actor == 'dependabot[bot]' && github.event.pull_request.head.repo.full_name == 'octo/repo'
        runs-on: ubuntu-latest
        steps:
          - uses: actions/checkout@v4
            with:
              ref: ${{ github.event.pull_request.head.sha }}
          - run: |
              make tidy
              git push origin HEAD:${{ github.event.pull_request.head.ref }}
"""


def test_same_repo_guard_with_literal_name(repo):
    repo.workflow(_SAME_REPO_JOB)
    assert repo.findings("AA002") == []
    assert repo.findings("AA011") == []  # the bot check can't be spoofed from a fork that never gets in
    [injection] = repo.findings("AA001")
    assert injection.severity is Severity.LOW
    assert "write access" in injection.message


def test_or_guard_does_not_protect(repo):
    repo.workflow(_SAME_REPO_JOB.replace("&& github.event.pull_request", "|| github.event.pull_request"))
    assert [f.severity for f in repo.findings("AA002")] == [Severity.CRITICAL]
    assert [f.severity for f in repo.findings("AA001")] == [Severity.CRITICAL]
    assert len(repo.findings("AA011")) == 1


# --- what counts as checking out and running PR code ----------------------------------


def test_fetching_a_pull_request_ref_is_not_a_checkout(repo):
    repo.workflow("""
        on: pull_request_target
        jobs:
          export:
            runs-on: ubuntu-latest
            steps:
              - run: |
                  git clone --depth 1 https://github.com/octo/repo repo
                  cd repo
                  git fetch origin pull/${{ github.event.pull_request.number }}/head:pr
              - run: |
                  pip install -r repo/requirements.txt
                  python repo/export.py
    """)
    assert repo.findings("AA002") == []


def test_fetch_then_checkout_in_a_later_step(repo):
    repo.workflow("""
        on: pull_request_target
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - run: git fetch origin pull/${{ github.event.pull_request.number }}/head:pr
              - run: git checkout pr
              - run: make
    """)
    [finding] = repo.findings("AA002")
    assert finding.severity is Severity.CRITICAL


@pytest.mark.parametrize(("run", "severity"), [
    ("make generate -C tools FOLDER=pr\ngit -C pr diff --exit-code", Severity.HIGH),  # reads pr/, runs base code
    ("cd pr && make", Severity.CRITICAL),
    ("make -C pr test", Severity.CRITICAL),
    ("npm --prefix pr install", Severity.CRITICAL),
    ("./pr/build.sh", Severity.CRITICAL),
])
def test_checkout_into_a_subdirectory(repo, run, severity):
    body = "\n".join("                  " + line for line in run.splitlines())
    repo.workflow(f"""
        on: pull_request_target
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/checkout@v4
              - uses: actions/checkout@v4
                with:
                  ref: ${{{{ github.event.pull_request.head.sha }}}}
                  path: pr
              - run: |
{body}
    """)
    [finding] = repo.findings("AA002")
    assert finding.severity is severity
    assert "into `pr/`" in " ".join(finding.details)


def test_working_directory_in_the_checkout_runs_it(repo):
    repo.workflow("""
        on: pull_request_target
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/checkout@v4
                with:
                  ref: ${{ github.event.pull_request.head.sha }}
                  path: ./pr
              - run: npm test
                working-directory: pr/web
    """)
    [finding] = repo.findings("AA002")
    assert finding.severity is Severity.CRITICAL


def test_maintainer_check_lowers_severity(repo):
    repo.workflow("""
        on:
          issue_comment:
            types: [created]
        jobs:
          bench:
            if: github.event.issue.pull_request && startsWith(github.event.comment.body, '/bench')
            runs-on: ubuntu-latest
            steps:
              - uses: TheModdingInquisition/actions-team-membership@v1
                with:
                  team: maintainers
                  exit: true
              - uses: xt0rted/pull-request-comment-branch@v2
                id: branch
              - uses: actions/checkout@v4
                with:
                  ref: ${{ steps.branch.outputs.head_sha }}
              - run: npm ci && npm run bench
    """)
    [finding] = repo.findings("AA002")
    assert finding.severity is Severity.HIGH
    assert any("maintainer" in d for d in finding.details)


def test_permission_lookup_in_a_script_lowers_severity(repo):
    repo.workflow("""
        on: issue_comment
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/github-script@v7
                with:
                  script: |
                    const { data } = await github.rest.repos.getCollaboratorPermissionLevel({
                      ...context.repo, username: context.actor });
                    if (data.permission !== 'admin') core.setFailed('no');
              - run: gh pr checkout ${{ github.event.issue.number }} && make
    """)
    [finding] = repo.findings("AA002")
    assert finding.severity is Severity.HIGH


def test_label_only_trigger_lowers_severity(repo):
    repo.workflow("""
        on:
          pull_request_target:
            types: [labeled]
        jobs:
          try:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/checkout@v4
                with:
                  ref: ${{ github.event.pull_request.head.sha }}
              - run: make
    """)
    [finding] = repo.findings("AA002")
    assert finding.severity is Severity.HIGH
    assert any("label" in d for d in finding.details)


def test_other_trigger_types_keep_full_severity(repo):
    repo.workflow("""
        on:
          pull_request_target:
            types: [labeled, synchronize]
        jobs:
          try:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/checkout@v4
                with:
                  ref: ${{ github.event.pull_request.head.sha }}
              - run: make
    """)
    [finding] = repo.findings("AA002")
    assert finding.severity is Severity.CRITICAL


# --- cache poisoning: only jobs that can publish ---------------------------------------


@pytest.mark.parametrize(("permissions", "reported"), [
    ("contents: read", False),
    ("{}", False),
    ("read-all", False),
    ("contents: write", True),
    ("packages: write", True),
    ("write-all", True),
    (None, True),  # the repository default may be write-all
])
def test_tag_build_with_cache_needs_publish_rights(repo, permissions, reported):
    if permissions is None:
        block = ""
    elif ":" in permissions:
        block = f"permissions:\n  {permissions}\n"
    else:
        block = f"permissions: {permissions}\n"
    repo.write(".github/workflows/wf.yml", "on:\n  push:\n    tags: ['v*']\n" + block + (
        "jobs:\n"
        "  test:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "      - uses: actions/setup-go@v5\n"
        "      - run: go test ./...\n"
    ))
    assert bool(repo.findings("AA014")) is reported


# --- workflow_run: who can start the upstream run? ---------------------------------------

_PUBLISH = """
    on:
      workflow_run:
        workflows: [UPSTREAM]
        types: [completed]
    jobs:
      publish:
        runs-on: ubuntu-latest
        permissions:
          contents: write
        steps:
          - uses: actions/checkout@v4
            with:
              ref: ${{ github.event.workflow_run.head_sha }}
          - uses: actions/download-artifact@v4
            with:
              run-id: ${{ github.event.workflow_run.id }}
              github-token: ${{ github.token }}
          - run: ./release.sh
"""


@pytest.mark.parametrize(("upstream_on", "trusted"), [
    ("on:\n  push:\n    branches: [main]\n  workflow_dispatch:\n", True),
    ("on: [push, schedule, release]\n", True),
    ("on:\n  push:\n    branches: [main]\n  pull_request:\n", False),
    ("on: pull_request_review\n", False),
    ("on:\n  workflow_run:\n    workflows: [Other]\n", False),  # a chain: whatever starts that may be a fork
])
def test_workflow_run_upstream_triggers(repo, upstream_on, trusted):
    repo.write(".github/workflows/build.yml", "name: Build\n" + upstream_on +
               "jobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make\n")
    repo.workflow(_PUBLISH.replace("UPSTREAM", "Build"), name="publish.yml")
    found = {f.rule_id for f in repo.findings() if f.severity >= Severity.HIGH}
    assert ({"AA002", "AA003"} & found == set()) is trusted


def test_workflow_run_upstream_not_scanned_is_untrusted(repo):
    repo.workflow(_PUBLISH.replace("UPSTREAM", "Somewhere Else"), name="publish.yml")
    assert [f.severity for f in repo.findings("AA002")] == [Severity.CRITICAL]


def test_workflow_run_upstream_named_by_file(repo):
    repo.write(".github/workflows/build.yml", "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n"
               "    steps:\n      - run: make\n")
    repo.workflow(_PUBLISH.replace("UPSTREAM", "build.yml"), name="publish.yml")
    assert repo.findings("AA002") == []


def test_make_in_an_unrelated_string_does_not_run_the_checkout(repo):
    repo.workflow("""
        on: pull_request_target
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/checkout@v4
              - uses: actions/checkout@v4
                with:
                  ref: ${{ github.event.pull_request.head.ref }}
                  repository: ${{ github.event.pull_request.head.repo.full_name }}
                  path: pr
              - run: |
                  make generate FOLDER=pr
                  git -C pr diff --exit-code || (echo 'run "make generate" or apply this' && git -C pr diff && exit 1)
    """)
    [finding] = repo.findings("AA002")
    assert finding.severity is Severity.HIGH


def test_label_gate_follows_reusable_workflow_calls(repo):
    repo.workflow("""
        on:
          pull_request_target:
            types: labeled
        jobs:
          dispatch:
            uses: ./.github/workflows/dispatch.yml
    """, name="try.yml")
    repo.workflow("""
        on: workflow_call
        jobs:
          build:
            uses: ./.github/workflows/build.yml
    """, name="dispatch.yml")
    repo.workflow("""
        on: [workflow_call, workflow_dispatch]
        jobs:
          build:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/checkout@v4
                if: github.event_name == 'pull_request_target'
                with:
                  ref: ${{ github.event.pull_request.head.sha }}
              - run: make
    """, name="build.yml")
    repo.workflow("""
        on: [push, schedule]
        jobs:
          build:
            uses: ./.github/workflows/build.yml
    """, name="nightly.yml")  # brings no privileged event in
    [finding] = repo.findings("AA002")
    assert finding.severity is Severity.HIGH
    # One caller without the label gate is enough to make it exploitable.
    repo.workflow("""
        on: pull_request_target
        jobs:
          build:
            uses: ./.github/workflows/build.yml
    """, name="ungated.yml")
    [finding] = repo.findings("AA002")
    assert finding.severity is Severity.CRITICAL
