"""What keeps outsiders out: conditions evaluated per event, guard steps, gating jobs, callers (guards.py).

Each case is modelled on a pattern found in real repositories during stress testing.
"""

from __future__ import annotations

import pytest

from actaudit.expressions import parse
from actaudit.guards import UNKNOWN, World, condition_blocks, evaluate
from actaudit.models import Severity

OUTSIDER = World(maintainer=False, event="pull_request_target")
MAINTAINER = World(maintainer=True, event="pull_request_target")


@pytest.mark.parametrize(("condition", "outsider", "maintainer"), [
    ("github.event.pull_request.head.repo.full_name == github.repository", True, True),
    ("contains(fromJSON('[\"OWNER\", \"MEMBER\", \"COLLABORATOR\"]'), github.event.pull_request.author_association)",
     True, True),
    ("github.event.comment.author_association == 'MEMBER'", True, False),
    ("github.actor == 'octocat'", True, False),
    ("contains(fromJSON('[\"alice\", \"bob\"]'), github.actor)", True, False),
    ("github.actor == 'dependabot[bot]'", False, False),  # a bot can be made to act on an outsider's PR
    ("github.event.label.name == 'safe to test'", True, False),
    ("github.event.action == 'labeled'", True, False),
    ("github.event.action == 'opened'", False, False),
    ("contains(github.event.pull_request.labels.*.name, 'ok')", False, False),  # labels stay on new pushes
    ("github.event.pull_request.merged == true", True, False),
    ("always()", False, False),
    ("github.repository == 'octo/repo'", False, False),
    ("startsWith(github.head_ref, 'dependabot/')", False, False),  # the outsider names their branch
])
def test_condition_blocks(condition, outsider, maintainer):
    assert condition_blocks(condition, OUTSIDER) is outsider
    assert condition_blocks(condition, MAINTAINER) is maintainer


def test_event_specific_branches_of_a_condition():
    condition = "github.event_name != 'workflow_run' || github.event.workflow_run.head_repository.full_name == " \
                "github.repository"
    assert condition_blocks(condition, World(True, "workflow_run"))
    assert not condition_blocks(condition, World(True, "push"))


def test_null_semantics():
    # For issue_comment there is no pull_request: `!null` is true and `null == false` is true.
    world = World(True, "issue_comment")
    assert evaluate(parse("!github.event.pull_request.head.repo.fork"), world) is True
    assert evaluate(parse("github.event.pull_request.head.repo.fork == false"), world) is True
    assert evaluate(parse("github.event.pull_request.head.repo.fork"), World(True, None)) is UNKNOWN


def test_text_around_expressions_is_always_true():
    assert not condition_blocks("${{ github.actor }} == octocat", OUTSIDER)


# --- guard steps ------------------------------------------------------------------------------------------------

FORK_GUARD = """
    on:
      pull_request_target:
        types: [opened, synchronize]
    permissions:
      contents: write
    jobs:
      build:
        runs-on: ubuntu-latest
        steps:
          - name: Refuse forks
            env:
              HEAD_REPO: ${{ github.event.pull_request.head.repo.full_name }}
            run: |
              if [ "$HEAD_REPO" != "$GITHUB_REPOSITORY" ]; then
                echo "::error::forks are not allowed"
                exit 1
              fi
          - uses: actions/checkout@v4
            with:
              ref: ${{ github.event.pull_request.head.sha }}
          - run: make && echo "${{ github.event.pull_request.title }}"
"""


def test_step_that_stops_forks(repo):
    repo.workflow(FORK_GUARD)
    assert repo.findings("AA002") == []
    [injection] = repo.findings("AA001")
    assert injection.severity is Severity.LOW
    assert "Refuse forks" in injection.message


def test_guard_after_the_step_does_not_count(repo):
    lines = FORK_GUARD.splitlines()
    guard = lines[10:18]
    rest = lines[:10] + lines[18:]
    repo.workflow("\n".join(rest + guard) + "\n")
    assert [f.severity for f in repo.findings("AA002")] == [Severity.CRITICAL]


def test_guard_that_may_continue_does_not_count(repo):
    repo.workflow(FORK_GUARD.replace("- name: Refuse forks",
                                     "- name: Refuse forks\n            continue-on-error: true"))
    assert [f.severity for f in repo.findings("AA002")] == [Severity.CRITICAL]


def test_failing_step_with_a_condition(repo):
    repo.workflow(FORK_GUARD.replace('''            env:
              HEAD_REPO: ${{ github.event.pull_request.head.repo.full_name }}
            run: |
              if [ "$HEAD_REPO" != "$GITHUB_REPOSITORY" ]; then
                echo "::error::forks are not allowed"
                exit 1
              fi''', '''            if: github.event.pull_request.head.repo.fork
            run: |
              echo "::error::forks are not allowed"
              exit 1'''))
    assert repo.findings("AA002") == []


def test_actor_allow_list_needs_a_maintainer(repo):
    repo.workflow(FORK_GUARD.replace('"$HEAD_REPO" != "$GITHUB_REPOSITORY"', '"$GITHUB_ACTOR" != "release-bot"'))
    [checkout] = repo.findings("AA002")
    assert checkout.severity is Severity.HIGH
    assert any("allowed users" in d for d in checkout.details)
    [injection] = repo.findings("AA001")
    assert injection.severity is Severity.HIGH  # one level down: a maintainer has to start it


# --- gating jobs ---------------------------------------------------------------------------------------------

AUTHORIZE = """
    on:
      issue_comment:
        types: [created]
    jobs:
      authorize:
        runs-on: ubuntu-latest
        outputs:
          allowed: ${{ steps.check.outputs.allowed }}
        steps:
          - id: check
            uses: actions/github-script@v7
            with:
              script: |
                const { data } = await github.rest.repos.getCollaboratorPermissionLevel({
                  owner: context.repo.owner, repo: context.repo.repo, username: context.actor });
                core.setOutput('allowed', ['admin', 'write'].includes(data.permission));
      test:
        needs: authorize
        if: needs.authorize.outputs.allowed == 'true'
        runs-on: ubuntu-latest
        permissions:
          contents: write
        steps:
          - uses: actions/checkout@v4
            with:
              ref: refs/pull/${{ github.event.issue.number }}/head
          - run: npm test
"""


def test_permission_check_in_a_needed_job(repo):
    repo.workflow(AUTHORIZE)
    [checkout] = repo.findings("AA002")
    assert checkout.severity is Severity.HIGH
    assert any("`authorize` finds that the user has write access" in d for d in checkout.details)


def test_needed_job_that_is_not_waited_for(repo):
    repo.workflow(AUTHORIZE.replace("if: needs.authorize.outputs.allowed == 'true'", "if: always()"))
    assert [f.severity for f in repo.findings("AA002")] == [Severity.CRITICAL]


def test_failing_gate_job(repo):
    repo.workflow(AUTHORIZE.replace("core.setOutput('allowed', ['admin', 'write'].includes(data.permission));",
                                    "if (!['admin', 'write'].includes(data.permission)) core.setFailed('no');")
                  .replace("        if: needs.authorize.outputs.allowed == 'true'\n", ""))
    [checkout] = repo.findings("AA002")
    assert checkout.severity is Severity.HIGH
    assert any("needs `authorize`" in d for d in checkout.details)


def test_gate_is_inherited_by_a_reusable_workflow(repo):
    repo.workflow(AUTHORIZE.replace('''        runs-on: ubuntu-latest
        permissions:
          contents: write
        steps:
          - uses: actions/checkout@v4
            with:
              ref: refs/pull/${{ github.event.issue.number }}/head
          - run: npm test
''', '''        uses: ./.github/workflows/test.yml
'''))
    repo.workflow("""
        on: workflow_call
        jobs:
          test:
            runs-on: ubuntu-latest
            permissions:
              contents: write
            steps:
              - uses: actions/checkout@v4
                with:
                  ref: refs/pull/${{ github.event.issue.number }}/head
              - run: npm test
    """, name="test.yml")
    [checkout] = repo.findings("AA002")
    assert checkout.location.path.endswith("test.yml")
    assert any("every call to it is gated" in d for d in checkout.details)


def test_disabled_job(repo):
    repo.workflow(AUTHORIZE.replace("if: needs.authorize.outputs.allowed == 'true'", "if: false"))
    assert repo.findings("AA002") == []


# --- what a checkout gets ----------------------------------------------------------------------------------

def _checkout(ref: str, extra: str = "", condition: str = "") -> str:
    return f"""
        on:
          pull_request_target:
            types: [opened, synchronize, closed]
        permissions:
          contents: write
        jobs:
          build:
            {condition}
            runs-on: ubuntu-latest
            steps:
              - uses: actions/checkout@v4
                with:
                  ref: {ref}
                  {extra}
              - run: npm ci
    """


def test_branch_name_is_resolved_in_this_repository(repo):
    repo.workflow(_checkout("${{ github.head_ref }}"))
    assert repo.findings("AA002") == []


def test_branch_name_in_the_fork(repo):
    repo.workflow(_checkout("${{ github.head_ref }}",
                            "repository: ${{ github.event.pull_request.head.repo.full_name }}"))
    assert [f.severity for f in repo.findings("AA002")] == [Severity.CRITICAL]


def test_merged_commit(repo):
    repo.workflow(_checkout("${{ github.event.pull_request.merge_commit_sha }}",
                            condition="if: github.event.pull_request.merged == true"))
    assert repo.findings("AA002") == []


def test_head_branch_after_merge_is_still_the_fork(repo):
    # The fork's branch can get new commits after the merge; only the merged commits were reviewed.
    repo.workflow(_checkout("${{ github.event.pull_request.head.ref }}",
                            "repository: ${{ github.event.pull_request.head.repo.full_name }}",
                            condition="if: github.event.pull_request.merged == true"))
    assert len(repo.findings("AA002")) == 1


def test_job_without_anything_to_steal(repo):
    repo.workflow(_checkout("${{ github.event.pull_request.head.sha }}").replace("contents: write", "contents: read"))
    [checkout] = repo.findings("AA002")
    assert checkout.severity is Severity.HIGH
    assert any("read-only cache" in d for d in checkout.details)


def test_script_from_outside_the_checkout(repo):
    repo.workflow("""
        on: issue_comment
        permissions:
          contents: write
        jobs:
          snapshots:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/checkout@v4
                with:
                  ref: refs/pull/${{ github.event.issue.number }}/head
                  path: repo
              - uses: actions/checkout@v4
                with:
                  path: tools
              - run: python ../tools/scripts/unpack.py ../assets
                working-directory: repo
    """)
    [checkout] = repo.findings("AA002")
    assert checkout.severity is Severity.HIGH  # checked out, but nothing from it is seen running


# --- `uses: $/...`: this repository at the running commit -----------------------------------------------------

SELF_ACTION = """
    on: pull_request_target
    permissions:
      contents: write
    jobs:
      build:
        runs-on: ubuntu-latest
        steps:
          - uses: actions/checkout@v4
            with:
              ref: ${{ github.event.pull_request.head.sha }}
          - uses: {uses}/.github/actions/setup
"""


@pytest.mark.parametrize(("uses", "action_run", "severity"), [
    ("./", "echo setting up", Severity.CRITICAL),  # loaded from the checked-out pull request
    ("$", "echo setting up", Severity.HIGH),  # loaded from the workflow's commit, runs nothing from the PR
    ("$", "npm ci", Severity.CRITICAL),  # trusted action, but it installs the PR's dependencies
])
def test_self_repository_actions(repo, uses, action_run, severity):
    repo.write(".github/actions/setup/action.yml", f"""
        runs:
          using: composite
          steps:
            - run: {action_run}
              shell: bash
    """)
    repo.workflow(SELF_ACTION.replace("{uses}/", "./" if uses == "./" else "$/"))
    [checkout] = repo.findings("AA002")
    assert checkout.severity is severity
    if uses == "./":
        assert any("`uses: $/.github/actions/setup`" in d for d in checkout.details)


def test_artifact_download_for_own_branches_only(repo):
    workflow = """
        on:
          workflow_run:
            workflows: [CI]
            types: [completed]
        jobs:
          deploy:
            if: github.event.workflow_run.head_repository.full_name == github.repository
            runs-on: ubuntu-latest
            steps:
              - uses: actions/download-artifact@v4
                with:
                  run-id: ${{ github.event.workflow_run.id }}
                  github-token: ${{ github.token }}
              - run: ./deploy.sh
    """
    repo.workflow(workflow)
    assert repo.findings("AA003") == []
    repo.workflow(workflow.replace("            if: github.event.workflow_run.head_repository.full_name == "
                                   "github.repository\n", ""))
    assert [f.severity for f in repo.findings("AA003")] == [Severity.HIGH]


@pytest.mark.parametrize("script", [
    # a different (lower-case) shell variable: shell names are case-sensitive
    '''head_repo="$(gh api repos/x/pulls/1 --jq .head.repo.full_name)"
              if [ "${head_repo}" != "${GITHUB_REPOSITORY}" ]; then echo fork; fi
              [ -n "$X" ] || exit 1''',
    # the comparison only sets an output; the `exit 1` belongs to something else
    '''if [ "$HEAD_REPO" != "$GITHUB_REPOSITORY" ]; then
                echo "same_repo=false" >> "$GITHUB_OUTPUT"
              fi
              test -f x || exit 1''',
])
def test_decoy_guards(repo, script):
    repo.workflow(FORK_GUARD.replace('''if [ "$HEAD_REPO" != "$GITHUB_REPOSITORY" ]; then
                echo "::error::forks are not allowed"
                exit 1
              fi''', script))
    assert [f.severity for f in repo.findings("AA002")] == [Severity.CRITICAL]


def test_one_line_guard(repo):
    repo.workflow(FORK_GUARD.replace('''if [ "$HEAD_REPO" != "$GITHUB_REPOSITORY" ]; then
                echo "::error::forks are not allowed"
                exit 1
              fi''', '''[ "$HEAD_REPO" != "$GITHUB_REPOSITORY" ] && exit 1'''))
    assert repo.findings("AA002") == []


def test_nested_self_repository_action_running_pr_code(repo):
    repo.write(".github/actions/outer/action.yml", """
        runs:
          using: composite
          steps:
            - uses: $/.github/actions/inner
    """)
    repo.write(".github/actions/inner/action.yml", """
        runs:
          using: composite
          steps:
            - run: make
              shell: bash
    """)
    repo.workflow(SELF_ACTION.replace("{uses}/.github/actions/setup", "$/.github/actions/outer"))
    assert [f.severity for f in repo.findings("AA002")] == [Severity.CRITICAL]
