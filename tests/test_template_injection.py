from __future__ import annotations

from actaudit.models import Severity


def test_issue_title_in_run_is_critical(repo):
    repo.workflow("""
        on: issues
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - run: echo "${{ github.event.issue.title }}"
    """)
    [finding] = repo.findings("AA001")
    assert finding.severity is Severity.CRITICAL
    assert (finding.location.line, finding.location.column) == (6, 20)
    assert "`issues`" in finding.message


def test_exact_column_inside_block_scalar(repo):
    repo.workflow("""
        on: pull_request_target
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - run: |
                  echo one
                  echo "branch: ${{ github.head_ref }}" "${{ github.head_ref }}"
    """)
    found = repo.findings("AA001")
    assert [(f.location.line, f.location.column) for f in found] == [(8, 25), (8, 50)]


def test_env_variable_is_safe_but_env_context_is_not(repo):
    repo.workflow("""
        on: issue_comment
        jobs:
          a:
            runs-on: ubuntu-latest
            env:
              BODY: ${{ github.event.comment.body }}
            steps:
              - run: echo "$BODY"
              - run: echo "${{ env.BODY }}"
    """)
    [finding] = repo.findings("AA001")
    assert finding.location.line == 9
    assert " -> ".join(finding.flow).startswith("github.event.comment.body (comment body) -> env.BODY")


def test_boolean_expressions_are_safe(repo):
    repo.workflow("""
        on: pull_request_target
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - run: echo "${{ contains(github.event.pull_request.title, 'wip') }}"
              - run: echo "${{ github.event.pull_request.title == 'x' }}"
              - run: echo "${{ github.event.pull_request.head.sha }} ${{ github.event.pull_request.number }}"
    """)
    assert repo.findings("AA001") == []


def test_dormant_source_is_low(repo):
    repo.workflow("""
        on: push
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - run: echo "${{ github.event.issue.title }}"
    """)
    [finding] = repo.findings("AA001")
    assert finding.severity is Severity.LOW
    assert "dormant" in finding.message


def test_step_output_written_from_tainted_env(repo):
    repo.workflow("""
        on: pull_request_target
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - id: meta
                env:
                  TITLE: ${{ github.event.pull_request.title }}
                run: echo "title=$TITLE" >> "$GITHUB_OUTPUT"
              - id: safe
                run: echo "sha=$GITHUB_SHA" >> "$GITHUB_OUTPUT"
              - run: echo "${{ steps.meta.outputs.title }} ${{ steps.safe.outputs.sha }}"
    """)
    [finding] = repo.findings("AA001")
    assert "steps.meta.outputs.title" in finding.message
    assert finding.severity is Severity.CRITICAL


def test_github_env_write_taints_later_steps(repo):
    repo.workflow("""
        on: issues
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - env:
                  T: ${{ github.event.issue.title }}
                run: echo "ISSUE_TITLE=$T" >> $GITHUB_ENV
              - run: echo "${{ env.ISSUE_TITLE }}"
    """)
    [finding] = repo.findings("AA001")
    assert "$GITHUB_ENV ISSUE_TITLE" in finding.flow


def test_job_outputs_flow_through_needs_and_matrix(repo):
    repo.workflow("""
        on: issue_comment
        jobs:
          parse:
            runs-on: ubuntu-latest
            outputs:
              targets: ${{ steps.p.outputs.targets }}
            steps:
              - id: p
                run: echo "targets=${{ toJSON(github.event.comment.body) }}" >> $GITHUB_OUTPUT
          build:
            needs: parse
            runs-on: ubuntu-latest
            strategy:
              matrix:
                target: ${{ fromJSON(needs.parse.outputs.targets) }}
            steps:
              - run: make ${{ matrix.target }}
              - run: echo ${{ needs.parse.outputs.targets }}
    """)
    found = repo.findings("AA001")
    lines = sorted(f.location.line for f in found)
    assert lines == [9, 17, 18]
    matrix = next(f for f in found if f.location.line == 17)
    assert "needs.parse.outputs.targets -> matrix.target" in " -> ".join(matrix.flow)


def test_github_script_sink(repo):
    repo.workflow("""
        on: discussion
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/github-script@v7
                with:
                  script: console.log("${{ github.event.discussion.title }}")
    """)
    [finding] = repo.findings("AA001")
    assert "github-script" in finding.message and finding.severity is Severity.CRITICAL


def test_tainted_output_action(repo):
    repo.workflow("""
        on: pull_request
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - id: changed
                uses: tj-actions/changed-files@0123456789abcdef0123456789abcdef01234567
              - run: for f in ${{ steps.changed.outputs.all_changed_files }}; do lint "$f"; done
    """)
    [finding] = repo.findings("AA001")
    assert finding.severity is Severity.MEDIUM  # fork pull_request: no secrets


def test_workflow_dispatch_inputs(repo):
    repo.workflow("""
        on:
          workflow_dispatch:
            inputs:
              name: {type: string}
              env: {type: choice, options: [dev, prod]}
              dry: {type: boolean}
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - run: echo ${{ inputs.name }} ${{ inputs.env }} ${{ inputs.dry }} ${{ github.event.inputs.name }}
    """)
    found = repo.findings("AA001")
    assert sorted(f.location.column for f in found) == [19, 74]
    assert {f.severity for f in found} == {Severity.LOW}


def test_reusable_workflow_inputs_are_traced_from_callers(repo):
    repo.workflow("""
        on: pull_request_target
        jobs:
          call:
            uses: ./.github/workflows/callee.yml
            with:
              title: ${{ github.event.pull_request.title }}
              safe: ${{ github.event.pull_request.number }}
    """, name="caller.yml")
    repo.workflow("""
        on:
          workflow_call:
            inputs:
              title: {type: string}
              safe: {type: string}
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - run: echo "${{ inputs.title }}"
              - run: echo "${{ inputs.safe }}"
    """, name="callee.yml")
    found = {f.location.line: f for f in repo.findings("AA001")}
    assert found[10].severity is Severity.CRITICAL
    assert "from .github/workflows/caller.yml:4" in " -> ".join(found[10].flow)
    assert found[11].severity is Severity.LOW  # only the generic "depends on the caller" warning


def test_reusable_workflow_without_callers(repo):
    repo.workflow("""
        on:
          workflow_call:
            inputs:
              title: {type: string}
              count: {type: number}
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - run: echo "${{ inputs.title }} ${{ inputs.count }}"
              - run: echo "${{ github.event.pull_request.title }}"
    """)
    found = {f.location.line: f.severity for f in repo.findings("AA001")}
    assert found == {10: Severity.LOW, 11: Severity.HIGH}


def test_composite_action_inputs_from_local_caller(repo):
    repo.write(".github/actions/greet/action.yml", """
        name: greet
        description: greet
        inputs:
          who: {description: who}
        runs:
          using: composite
          steps:
            - shell: bash
              run: echo "hello ${{ inputs.who }}"
    """)
    repo.workflow("""
        on: issues
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - uses: ./.github/actions/greet
                with:
                  who: ${{ github.event.issue.user.login }} ${{ github.event.issue.title }}
    """)
    [finding] = repo.findings("AA001")
    assert finding.location.path == ".github/actions/greet/action.yml"
    assert finding.severity is Severity.CRITICAL
    assert finding.flow[0].startswith("github.event.issue.title")


def test_bare_if_condition_is_not_a_sink(repo):
    repo.workflow("""
        on: issues
        jobs:
          a:
            runs-on: ubuntu-latest
            if: github.event.issue.title != ''
            steps:
              - if: ${{ github.event.issue.body }}
                run: echo hi
    """)
    assert repo.findings("AA001") == []
