"""--resolve-remote / --verify-pins, tested offline with a fake fetcher."""

from __future__ import annotations

import textwrap

import pytest

from actaudit.models import Severity
from actaudit.remote import API, RAW, NotFound, RateLimited
from actaudit.resolve import DependencyResolver

SHA_A = "a" * 40
SHA_B = "b" * 40
SHA_TAG_OBJECT = "c" * 40


class FakeGitHub:
    def __init__(self, files: dict[str, str]):
        self.files = {url: textwrap.dedent(body).lstrip("\n").encode() for url, body in files.items()}
        self.requests: list[str] = []
        self.rate_limited = False

    def __call__(self, url: str) -> bytes:
        self.requests.append(url)
        if self.rate_limited:
            raise RateLimited("GitHub API rate limit reached")
        if url not in self.files:
            raise NotFound(f"not found: {url}")
        return self.files[url]


def raw(owner_repo: str, ref: str, path: str) -> str:
    return f"{RAW}/{owner_repo}/{ref}/{path}"


SAY_ACTION = """
    name: Say
    inputs:
      text: {}
    outputs:
      echoed:
        value: ${{ steps.e.outputs.echoed }}
    runs:
      using: composite
      steps:
        - shell: bash
          run: echo "${{ inputs.text }}"
        - id: e
          shell: bash
          env:
            T: ${{ inputs.text }}
          run: echo "echoed=$T" >> "$GITHUB_OUTPUT"
"""


def resolver(tmp_path, files, **kwargs) -> tuple[DependencyResolver, FakeGitHub]:
    fake = FakeGitHub(files)
    return DependencyResolver(cache_dir=tmp_path / "cache", fetcher=fake, **kwargs), fake


def test_flow_into_third_party_action_is_reported_at_the_call_site(repo, tmp_path):
    deps, _ = resolver(tmp_path, {raw("acme/say", SHA_A, "action.yml"): SAY_ACTION})
    repo.workflow(f"""
        on: issues
        jobs:
          t:
            runs-on: ubuntu-latest
            steps:
              - uses: acme/say@{SHA_A} # v1.0.0
                with:
                  text: ${{{{ github.event.issue.title }}}}
    """)
    findings = repo.findings("AA001", dependencies=deps)
    assert len(findings) == 1
    [finding] = findings
    assert finding.location.path == ".github/workflows/wf.yml" and finding.location.line == 6
    assert finding.severity is Severity.CRITICAL
    assert finding.message.startswith(f"Inside the third-party `acme/say/action.yml@{SHA_A}`")
    assert "inputs.text (from .github/workflows/wf.yml:6)" in finding.flow
    assert finding.details[0].startswith(f"in acme/say/action.yml@{SHA_A}, line 11:")


def test_own_repository_fetched_by_ref_is_not_called_third_party(repo, tmp_path):
    # Real case: pytorch/pytorch calls `pytorch/pytorch/.github/workflows/_runner-determinator.yml@main`.
    deps, _ = resolver(tmp_path, {raw("acme/say", SHA_A, "action.yml"): SAY_ACTION})
    repo.workflow(f"""
        on: issues
        jobs:
          t:
            runs-on: ubuntu-latest
            steps:
              - uses: acme/say@{SHA_A}
                with:
                  text: ${{{{ github.event.issue.title }}}}
    """)
    [finding] = repo.findings("AA001", dependencies=deps, repository="acme/say")
    assert finding.message.startswith(f"Inside `acme/say/action.yml@{SHA_A}` (this repository, at that ref)")


def test_without_resolution_the_flow_is_invisible(repo):
    repo.workflow(f"""
        on: issues
        jobs:
          t:
            runs-on: ubuntu-latest
            steps:
              - uses: acme/say@{SHA_A}
                with:
                  text: ${{{{ github.event.issue.title }}}}
    """)
    assert repo.findings("AA001") == []


def test_third_party_outputs_carry_taint_back(repo, tmp_path):
    deps, _ = resolver(tmp_path, {raw("acme/say", SHA_A, "action.yml"): SAY_ACTION})
    repo.workflow(f"""
        on: issue_comment
        jobs:
          t:
            runs-on: ubuntu-latest
            steps:
              - id: say
                uses: acme/say@{SHA_A}
                with:
                  text: ${{{{ github.event.comment.body }}}}
              - run: ./post "${{{{ steps.say.outputs.echoed }}}}"
    """)
    by_line = {f.location.line: f for f in repo.findings("AA001", dependencies=deps)}
    assert by_line[10].severity is Severity.CRITICAL
    assert "steps.say.outputs.echoed" in by_line[10].flow
    assert 7 in by_line  # the echo inside the action, reported at the uses line


def test_constant_input_to_third_party_action_is_not_reported(repo, tmp_path):
    deps, _ = resolver(tmp_path, {raw("acme/say", SHA_A, "action.yml"): SAY_ACTION})
    repo.workflow(f"""
        on: issues
        jobs:
          t:
            runs-on: ubuntu-latest
            steps:
              - uses: acme/say@{SHA_A}
                with:
                  text: hello
    """)
    assert repo.findings("AA001", dependencies=deps) == []


def test_third_party_reusable_workflow(repo, tmp_path):
    deps, _ = resolver(tmp_path, {raw("acme/wf", SHA_A, ".github/workflows/build.yml"): """
        on:
          workflow_call:
            inputs:
              ref:
                type: string
        jobs:
          b:
            runs-on: ubuntu-latest
            steps:
              - run: git checkout ${{ inputs.ref }}
    """})
    repo.workflow(f"""
        on: pull_request_target
        jobs:
          call:
            uses: acme/wf/.github/workflows/build.yml@{SHA_A}
            with:
              ref: ${{{{ github.head_ref }}}}
    """)
    [finding] = repo.findings("AA001", dependencies=deps)
    assert finding.location.line == 4 and finding.severity is Severity.CRITICAL


def test_mutable_dependency_chain(repo, tmp_path):
    deps, _ = resolver(tmp_path, {
        raw("acme/outer", SHA_A, "action.yml"): f"""
            name: Outer
            runs:
              using: composite
              steps:
                - uses: acme/middle@{SHA_B}
        """,
        raw("acme/middle", SHA_B, "action.yml"): """
            name: Middle
            runs:
              using: composite
              steps:
                - uses: someone/setup@v1
        """,
        raw("acme/pinned", SHA_B, "action.yml"): """
            name: Pinned all the way
            runs:
              using: node20
              main: index.js
        """,
    })
    repo.workflow(f"""
        on: push
        jobs:
          t:
            runs-on: ubuntu-latest
            steps:
              - uses: acme/outer@{SHA_A}
              - uses: acme/pinned@{SHA_B}
    """)
    [finding] = repo.findings("AA012", dependencies=deps)
    assert finding.location.line == 6 and finding.severity is Severity.MEDIUM
    assert "runs `someone/setup@v1`" in finding.message
    assert finding.details == ["dependency chain: acme/outer -> acme/middle@" + SHA_B + " -> someone/setup@v1"]


def test_first_party_only_chain_is_low(repo, tmp_path):
    deps, _ = resolver(tmp_path, {raw("acme/outer", SHA_A, "action.yml"): """
        name: Outer
        runs:
          using: composite
          steps:
            - uses: actions/setup-node@v5
    """})
    repo.workflow(f"""
        on: push
        jobs:
          t:
            runs-on: ubuntu-latest
            steps:
              - uses: acme/outer@{SHA_A}
    """)
    [finding] = repo.findings("AA012", dependencies=deps)
    assert finding.severity is Severity.LOW


@pytest.mark.parametrize(("comment", "api", "expected"), [
    ("v2.0.0", {f"{API}/repos/acme/tool/git/ref/tags/v2.0.0": f'{{"object": {{"sha": "{SHA_A}", "type": "commit"}}}}'},
     None),
    ("v2.0.0", {
        f"{API}/repos/acme/tool/git/ref/tags/v2.0.0": f'{{"object": {{"sha": "{SHA_TAG_OBJECT}", "type": "tag"}}}}',
        f"{API}/repos/acme/tool/git/tags/{SHA_TAG_OBJECT}": f'{{"object": {{"sha": "{SHA_A}", "type": "commit"}}}}',
    }, None),
    ("v2.0.0", {f"{API}/repos/acme/tool/git/ref/tags/v2.0.0": f'{{"object": {{"sha": "{SHA_B}", "type": "commit"}}}}'},
     "has no commit `aaaaaaaaaaaa`"),  # the fake API knows no such commit
    ("v9.9.9", {}, "has no such tag"),
    ("v1_5", {f"{API}/repos/acme/tool/git/ref/tags/v1_5": f'{{"object": {{"sha": "{SHA_B}", "type": "commit"}}}}'},
     "The comment says `v1_5`"),
])
def test_pin_comment_verification(repo, tmp_path, comment, api, expected):
    files = {raw("acme/tool", SHA_A, "action.yml"): "name: Tool\nruns:\n  using: node20\n  main: x.js\n", **api}
    deps, _ = resolver(tmp_path, files, verify_pins=True)
    repo.workflow(f"""
        on: push
        jobs:
          t:
            runs-on: ubuntu-latest
            steps:
              - uses: acme/tool@{SHA_A} # {comment}
    """)
    found = repo.findings("AA013", dependencies=deps)
    if expected is None:
        assert found == []
    else:
        [finding] = found
        assert expected in finding.message and finding.location.line == 6


def test_unsafe_references_are_never_requested(repo, tmp_path):
    deps, fake = resolver(tmp_path, {})
    repo.workflow("""
        on: push
        jobs:
          t:
            runs-on: ubuntu-latest
            steps:
              - uses: acme/x/../../evil@v1
              - uses: acme/y@../main
              - uses: "acme/z@v1?x=1"
    """)
    repo.findings(dependencies=deps)
    assert fake.requests == []


def test_downloads_are_cached(repo, tmp_path):
    files = {raw("acme/say", SHA_A, "action.yml"): SAY_ACTION}
    repo.workflow(f"""
        on: push
        jobs:
          t:
            runs-on: ubuntu-latest
            steps:
              - uses: acme/say@{SHA_A}
              - uses: acme/missing@{SHA_B}
    """)
    first, fake1 = resolver(tmp_path, files)
    repo.findings(dependencies=first)
    assert len(fake1.requests) == 3  # action.yml, then missing action.yml and action.yaml
    second, fake2 = resolver(tmp_path, files)
    repo.findings(dependencies=second)
    assert fake2.requests == []  # SHA-pinned files and known-missing files never change


def test_rate_limit_and_missing_files_become_warnings(repo, tmp_path):
    deps, fake = resolver(tmp_path, {})
    fake.rate_limited = True
    repo.workflow(f"""
        on: push
        jobs:
          t:
            runs-on: ubuntu-latest
            steps:
              - uses: acme/one@{SHA_A}
              - uses: acme/two@{SHA_A}
    """)
    result = repo.scan(dependencies=deps)
    assert any("rate limit" in note for note in result.notes)
    assert len(fake.requests) == 1  # stopped after the first refusal

    deps, _ = resolver(tmp_path / "other", {})
    result = repo.scan(dependencies=deps)
    assert any("could not find an action or workflow file for `acme/one@" in n for n in result.notes)


def test_verify_pins_looks_up_whether_a_ref_is_a_tag_or_a_branch(repo, tmp_path):
    # Real case: `potiuk/get-workflow-origin@v1_5` is a tag and `octokit/request-action@v2.x` a branch.
    action = "name: Tool\nruns:\n  using: node20\n  main: x.js\n"
    files = {
        raw("acme/tagged", "v1_5", "action.yml"): action,
        raw("acme/branched", "v2.x", "action.yml"): action,
        raw("acme/gone", "release", "action.yml"): action,
        f"{API}/repos/acme/tagged/git/ref/tags/v1_5": f'{{"object": {{"sha": "{SHA_A}", "type": "commit"}}}}',
        f"{API}/repos/acme/branched/git/ref/heads/v2.x": f'{{"object": {{"sha": "{SHA_B}", "type": "commit"}}}}',
    }
    repo.workflow("""
        on: push
        jobs:
          t:
            runs-on: ubuntu-latest
            steps:
              - uses: acme/tagged@v1_5
              - uses: acme/branched@v2.x
              - uses: acme/gone@release
              - uses: acme/tagged@v1_5
    """)
    deps, fake = resolver(tmp_path, files, verify_pins=True)
    found = {f.location.line: f for f in repo.findings("AA005", dependencies=deps)}
    assert found[6].severity is Severity.MEDIUM and "the tag `v1_5` (checked" in found[6].message
    assert found[6].hint.endswith("`acme/tagged@<sha> # v1_5`.")
    assert found[7].severity is Severity.HIGH and "the branch `v2.x` (checked" in found[7].message
    assert found[8].severity is Severity.MEDIUM and "neither a tag nor a branch (checked" in found[8].message
    assert all(f.confidence.name == "HIGH" for f in found.values())
    lookups = [url for url in fake.requests if url.startswith(API)]
    assert len(lookups) == 5  # tag found; tag then branch; tag then branch; the repeated reference is cached


def test_ref_kind_lookup_is_skipped_for_unsafe_and_full_sha_references(tmp_path):
    from actaudit.workflow import parse_uses

    deps, fake = resolver(tmp_path, {})
    for uses in (f"acme/x@{SHA_A}", "acme/x@a/../../b", "acme/x"):
        deps._check_ref_kind(parse_uses(uses))
    assert fake.requests == []


def test_ref_kind_lookup_happens_once_even_when_it_fails(repo, tmp_path):
    deps, fake = resolver(tmp_path, {}, verify_pins=True)

    def forbidden(url):
        fake.requests.append(url)
        from actaudit.remote import RemoteError
        raise RemoteError(f"GitHub answered HTTP 403 for {url}")

    deps.fetcher = forbidden
    repo.workflow("""
        on: push
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - uses: acme/blocked@v3
              - uses: acme/blocked@v3
              - uses: acme/short@1a2b3c4
    """)
    result = repo.scan(dependencies=deps)
    lookups = [url for url in fake.requests if "/git/ref/" in url]
    assert lookups == [f"{API}/repos/acme/blocked/git/ref/tags/v3"]
    assert sum("could not look up `v3`" in note for note in result.notes) == 1
    [finding] = [f for f in result.findings if f.rule_id == "AA005" and f.location.line == 6]
    assert "(checked" not in finding.message  # unverified: falls back to the name


@pytest.mark.parametrize(("comment", "extra", "severity", "expected"), [
    # Real-world shapes: pytorch pins harden-runner `# v2` to an older v2 commit; next.js pins mmm-matrix `# v1`
    # to the v1.0.5 release; `#4.1.7` names the tag `v4.1.7`; `# v2.x` is a branch.
    ("v2", {"compare": '{"status": "behind", "behind_by": 69}'}, Severity.LOW, "69 commits behind"),
    ("v1", {"tags": f'[{{"name": "v1.0.5", "commit": {{"sha": "{SHA_A}"}}}}]'}, Severity.LOW,
     "is release `v1.0.5`"),
    ("v2", {"compare": '{"status": "diverged", "ahead_by": 1, "behind_by": 3}', "commit": "{}"}, Severity.MEDIUM,
     "impostor commit"),
    ("v2", {"commit": "{}"}, Severity.MEDIUM, "impostor commit"),  # unrelated history, but the commit exists
    ("v2", {}, Severity.MEDIUM, "has no commit"),
])
def test_pin_mismatches_are_explained(repo, tmp_path, comment, extra, severity, expected):
    tool = f"{API}/repos/acme/tool"
    files = {
        raw("acme/tool", SHA_A, "action.yml"): "name: Tool\nruns:\n  using: node20\n  main: x.js\n",
        f"{tool}/git/ref/tags/{comment}": f'{{"object": {{"sha": "{SHA_B}", "type": "commit"}}}}',
    }
    if "tags" in extra:
        files[f"{tool}/tags?per_page=100"] = extra["tags"]
    if "compare" in extra:
        files[f"{tool}/compare/{SHA_B}...{SHA_A}"] = extra["compare"]
    if "commit" in extra:
        files[f"{tool}/commits/{SHA_A}"] = extra["commit"]
    deps, _ = resolver(tmp_path, files, verify_pins=True)
    repo.workflow(f"""
        on: push
        jobs:
          t:
            runs-on: ubuntu-latest
            steps:
              - uses: acme/tool@{SHA_A} # {comment}
    """)
    [finding] = repo.findings("AA013", dependencies=deps)
    assert finding.severity is severity and expected in finding.message


@pytest.mark.parametrize(("comment", "files"), [
    ("#4.1.7", {"tags/v4.1.7": f'{{"object": {{"sha": "{SHA_A}", "type": "commit"}}}}'}),
    ("# v2.x", {"heads/v2.x": f'{{"object": {{"sha": "{SHA_A}", "type": "commit"}}}}'}),
])
def test_pin_comments_without_v_or_naming_a_branch_are_matched(repo, tmp_path, comment, files):
    api = {f"{API}/repos/acme/tool/git/ref/{path}": body for path, body in files.items()}
    deps, _ = resolver(tmp_path, {raw("acme/tool", SHA_A, "action.yml"): "runs: {using: node20, main: x.js}\n",
                                  **api}, verify_pins=True)
    repo.workflow(f"""
        on: push
        jobs:
          t:
            runs-on: ubuntu-latest
            steps:
              - uses: acme/tool@{SHA_A} {comment}
    """)
    assert repo.findings("AA013", dependencies=deps) == []


@pytest.mark.parametrize(("comment", "expected"), [
    ("# v4.2.0", "v4.2.0"), ("#4.1.7", "4.1.7"), ("# v2.x", "v2.x"), ("# v1_5", "v1_5"), ("# tag=v3", "v3"),
    ("# 1.0.0.", "1.0.0"), ("# pinned", None),
    ("# 924af5fdc64061cfbf66fb584c8b07e2ac230c60", None),  # generated workflows repeat the SHA (VS Code)
])
def test_comment_version(comment, expected):
    from actaudit.resolve import _comment_version

    assert _comment_version(" " + comment) == expected
