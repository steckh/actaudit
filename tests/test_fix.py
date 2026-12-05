"""`actaudit fix`: quoting contexts, safe rewrites, review-only cases and verification."""

from __future__ import annotations

import pytest

from actaudit import cli
from actaudit import fix as fixer
from actaudit.expressions import find_expressions
from actaudit.fix import _base_name, plan_fixes, pwsh_contexts, sh_contexts, write_fixes

from .conftest import LAB


def contexts(script: str, shell: str = "sh") -> list[str]:
    spans = find_expressions(script)
    return (sh_contexts if shell == "sh" else pwsh_contexts)(script, spans)


# --- shell contexts ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("script", "expected"), [
    ('echo "${{ a }}"', ["double-quoted"]),
    ("echo ${{ a }}", ["unquoted"]),
    ("echo '${{ a }}'", ["single-quoted"]),
    ('echo "it\'s ${{ a }}"', ["double-quoted"]),
    ("echo 'say \"hi\"' ${{ a }}", ["unquoted"]),
    ('echo "x \\" ${{ a }}"', ["double-quoted"]),
    ('echo "$(printf %s "${{ a }}")"', ["double-quoted"]),
    ('echo "$(printf %s ${{ a }})"', ["unquoted"]),
    ("echo $(( ${{ a }} + 1 ))", ["arithmetic"]),
    ("echo `cat ${{ a }}`", ["backticks"]),
    ("# deploy ${{ a }}\necho done", ["comment"]),
    ("echo a#${{ a }}", ["unquoted"]),  # not a comment: # inside a word
    ("cat <<EOF\nhello ${{ a }}\nEOF\necho ${{ b }}", ["heredoc", "unquoted"]),
    ("cat <<'EOF'\nhello ${{ a }}\nEOF", ["quoted-heredoc"]),
    ("cat <<-EOF\n\thello ${{ a }}\n\tEOF\necho \"${{ b }}\"", ["heredoc", "double-quoted"]),
    ('cat <<A <<B\n${{ a }}\nA\n${{ b }}\nB\necho "${{ c }}"', ["heredoc", "heredoc", "double-quoted"]),
    ("echo \"${{ github.event.x == 'a\"' }}\"", ["double-quoted"]),  # quotes inside the expression are masked
])
def test_sh_contexts(script, expected):
    assert contexts(script) == expected


@pytest.mark.parametrize(("script", "expected"), [
    ('Write-Host "${{ a }}"', ["double-quoted"]),
    ("Write-Host '${{ a }}'", ["single-quoted"]),
    ("Write-Host ${{ a }}", ["unquoted"]),
    ('Write-Host "a `" ${{ a }}"', ["double-quoted"]),
    ("Write-Host 'it''s' ${{ a }}", ["unquoted"]),
    ('$x = @"\nhello ${{ a }}\n"@\nWrite-Host ${{ b }}', ["double-quoted", "unquoted"]),
    ("# note ${{ a }}", ["comment"]),
    ("<# block ${{ a }} #> Write-Host ${{ b }}", ["other", "unquoted"]),
])
def test_pwsh_contexts(script, expected):
    assert contexts(script, "pwsh") == expected


@pytest.mark.parametrize(("inner", "name"), [
    ("github.event.issue.title", "ISSUE_TITLE"),
    ("github.head_ref", "HEAD_REF"),
    ("inputs.message", "MESSAGE"),
    ("steps.command.outputs.command", "COMMAND"),
    ("needs.build.outputs.tag", "BUILD_TAG"),
    ("github.event.pull_request.labels.*.name", "LABELS_NAME"),
    ("format('{0}', github.event.issue.title)", "UNTRUSTED_VALUE"),
    ("inputs.path", "UNTRUSTED_PATH"),  # never shadow PATH
    ("inputs.node_options", "UNTRUSTED_NODE_OPTIONS"),
    ("inputs.github_token", "UNTRUSTED_GITHUB_TOKEN"),
])
def test_variable_names(inner, name):
    assert _base_name(inner) == name


# --- planning and rewriting ----------------------------------------------------------------------------------------


def test_rewrite_keeps_everything_else_and_is_verified(repo):
    path = repo.workflow("""
        # Triage issues.
        on: issues

        jobs:
          triage:
            runs-on: ubuntu-latest   # keep this comment
            permissions:
              issues: write
            steps:
              - name: Log
                run: |
                  # the title is ${{ github.event.issue.title }}
                  echo "Title: ${{ github.event.issue.title }}"
                  echo 'Body: ${{ github.event.issue.body }}'
              - run: echo "done"
    """)
    result = plan_fixes([repo.root])
    assert result.verified and result.removed == 2
    [plan] = result.changed
    assert plan.replaced == 2
    [review] = result.reviews
    assert review.expression == "${{ github.event.issue.body }}" and review.line == 14
    assert review.suggestion == "'\"${ISSUE_BODY}\"'"
    write_fixes(result)
    text = path.read_text(encoding="utf-8")
    assert text == (
        "# Triage issues.\n"
        "on: issues\n"
        "\n"
        "jobs:\n"
        "  triage:\n"
        "    runs-on: ubuntu-latest   # keep this comment\n"
        "    permissions:\n"
        "      issues: write\n"
        "    steps:\n"
        "      - name: Log\n"
        "        run: |\n"
        "          # the title is ${ISSUE_TITLE}\n"
        '          echo "Title: ${ISSUE_TITLE}"\n'
        "          echo 'Body: ${{ github.event.issue.body }}'\n"
        "        env:\n"
        "          ISSUE_TITLE: ${{ github.event.issue.title }}\n"
        '      - run: echo "done"\n'
    )
    remaining = repo.findings("AA001")
    assert [f.location.line for f in remaining] == [14]


def test_single_key_step_and_existing_env(repo):
    path = repo.workflow("""
        on: pull_request_target
        jobs:
          t:
            runs-on: [self-hosted, linux]
            steps:
              - run: echo "${{ github.head_ref }}"
              - env:
                  OTHER: x
                run: echo "${{ github.head_ref }} $HEAD_REF"
    """)
    result = plan_fixes([repo.root])
    assert result.verified
    write_fixes(result)
    assert path.read_text(encoding="utf-8").splitlines()[5:] == [
        '      - run: echo "${HEAD_REF}"',
        "        env:",
        "          HEAD_REF: ${{ github.head_ref }}",
        "      - env:",
        "          HEAD_REF_2: ${{ github.head_ref }}",
        "          OTHER: x",
        '        run: echo "${HEAD_REF_2} $HEAD_REF"',
    ]


def test_reuses_an_existing_variable_for_the_same_expression(repo):
    path = repo.workflow("""
        on: issues
        jobs:
          t:
            runs-on: ubuntu-latest
            steps:
              - env:
                  TITLE: ${{ github.event.issue.title }}
                run: echo "$TITLE / ${{ github.event.issue.title }}"
    """)
    result = plan_fixes([repo.root])
    write_fixes(result)
    assert path.read_text(encoding="utf-8").splitlines()[5:] == [
        "      - env:",
        "          TITLE: ${{ github.event.issue.title }}",
        '        run: echo "$TITLE / ${TITLE}"',
    ]


def test_powershell_and_composite_action(repo):
    action = repo.write(".github/actions/greet/action.yml", """
        name: Greet
        inputs:
          who: {}
        runs:
          using: composite
          steps:
            - shell: pwsh
              run: Write-Host "Hello ${{ inputs.who }}"
    """)
    repo.workflow("""
        on: issue_comment
        jobs:
          t:
            runs-on: windows-latest
            steps:
              - uses: actions/checkout@v5
              - uses: ./.github/actions/greet
                with:
                  who: ${{ github.event.comment.user.login }}
              - run: Write-Output "${{ github.event.comment.body }}"
    """)
    result = plan_fixes([repo.root])
    assert result.verified and sum(p.replaced for p in result.changed) == 2
    write_fixes(result)
    assert 'run: Write-Host "Hello ${env:WHO}"' in action.read_text(encoding="utf-8")
    assert repo.findings("AA001") == []


@pytest.mark.parametrize(("runs_on", "shell", "reason"), [
    ("${{ matrix.os }}", "", "shell can't be determined"),
    ("ubuntu-latest", "shell: python {0}", "shell can't be determined"),
])
def test_unknown_shell_is_review_only(repo, runs_on, shell, reason):
    repo.workflow(f"""
        on: issues
        jobs:
          t:
            runs-on: {runs_on}
            steps:
              - run: echo "${{{{ github.event.issue.title }}}}"
                {shell}
    """)
    result = plan_fixes([repo.root])
    assert result.changed == [] and reason in result.reviews[0].reason


def test_flow_style_env_is_review_only(repo):
    repo.workflow("""
        on: issues
        jobs:
          t:
            runs-on: ubuntu-latest
            steps:
              - env: {A: b}
                run: echo "${{ github.event.issue.title }}"
    """)
    result = plan_fixes([repo.root])
    assert result.changed == [] and "not a block mapping" in result.reviews[0].reason


def test_crlf_and_bom_are_preserved(repo):
    path = repo.workflow("on: push")
    text = "on: issues\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n" \
           "      - run: echo \"${{ github.event.issue.title }}\"\n"
    path.write_bytes(b"\xef\xbb\xbf" + text.encode().replace(b"\n", b"\r\n"))
    result = plan_fixes([repo.root])
    write_fixes(result)
    raw = path.read_bytes()
    assert raw.startswith(b"\xef\xbb\xbf") and b"\r\n" in raw and b"\n" not in raw.replace(b"\r\n", b"")
    assert b"ISSUE_TITLE: ${{ github.event.issue.title }}\r\n" in raw


def test_safe_values_are_left_alone(repo):
    repo.workflow("""
        on: issues
        jobs:
          t:
            runs-on: ubuntu-latest
            steps:
              - run: echo "${{ github.event.issue.number }} ${{ github.repository }}"
    """)
    result = plan_fixes([repo.root])
    assert result.plans == [] and result.reviews == []


def test_nothing_is_written_when_verification_fails(repo, monkeypatch):
    path = repo.workflow("""
        on: issues
        jobs:
          t:
            runs-on: ubuntu-latest
            steps:
              - run: echo "${{ github.event.issue.title }}"
    """)
    before = path.read_text(encoding="utf-8")
    monkeypatch.setattr(fixer, "_render", lambda plan: plan.text.replace("steps:", "steps: [oops"))
    result = plan_fixes([repo.root])
    assert result.changed == [] and any("not valid YAML" in e for e in result.errors)
    write_fixes(result)
    assert path.read_text(encoding="utf-8") == before


# --- CLI -----------------------------------------------------------------------------------------------------------


def test_fix_cli_dry_run_then_write(repo, capsys):
    path = repo.workflow("""
        on: issues
        jobs:
          t:
            runs-on: ubuntu-latest
            steps:
              - run: echo "${{ github.event.issue.title }}"
    """)
    original = path.read_text(encoding="utf-8")
    assert cli.main(["fix", str(repo.root), "--no-color"]) == 0
    out = capsys.readouterr().out
    assert '+      - run: echo "${ISSUE_TITLE}"' in out and "Run with --write to apply." in out
    assert path.read_text(encoding="utf-8") == original
    assert cli.main(["fix", str(repo.root), "--write", "--no-color"]) == 0
    assert "Moved 1 expression in 1 step (1 file) into env:" in capsys.readouterr().out
    assert cli.main(["fix", str(repo.root), "--no-color"]) == 0
    assert "Nothing to fix" in capsys.readouterr().out


def test_fixing_the_lab(capsys):
    assert cli.main(["fix", str(LAB / "vulnerable-repo"), "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "Would move 8 expressions in 8 steps (6 files) into env:" in out
    assert "8 template injection finding(s) are gone with nothing new" in out
    assert "Needs manual review (1):" in out and "process.env" in out
