from __future__ import annotations

import json

import pytest

from actaudit import remote
from actaudit.remote import RemoteError, fetch_repository, parse_spec, wanted


@pytest.mark.parametrize(
    ("spec", "expected"),
    [
        ("octo/repo", ("octo", "repo", None)),
        ("octo/repo@v1.2", ("octo", "repo", "v1.2")),
        ("https://github.com/octo/repo.git", ("octo", "repo", None)),
        ("octo/re.po@feature/x", ("octo", "re.po", "feature/x")),
    ],
)
def test_parse_spec(spec, expected):
    assert parse_spec(spec) == expected


@pytest.mark.parametrize("spec", ["octo", "octo/repo/extra", "../etc/passwd", ""])
def test_parse_spec_rejects(spec):
    with pytest.raises(RemoteError):
        parse_spec(spec)


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        (".github/workflows/ci.yml", True),
        (".github/workflows/nested/ci.yml", False),
        (".github/workflows/readme.md", False),
        ("action.yml", True),
        (".github/actions/x/action.yaml", True),
        ("node_modules/x/action.yml", False),
        ("../action.yml", False),
        ("a/../../action.yml", False),
        ("C:/action.yml", False),
    ],
)
def test_wanted(path, expected):
    assert wanted(path) is expected


WORKFLOW = b"on: push\njobs: {}\n"


def test_fetch_repository_lists_only_root_and_dot_github(monkeypatch, tmp_path):
    calls = []
    root_tree = {"tree": [
        {"path": ".github", "type": "tree", "sha": "abc123"},
        {"path": "action.yml", "type": "blob"},
        {"path": "src", "type": "tree", "sha": "def456"},
        {"path": "README.md", "type": "blob"},
    ]}
    github_tree = {"tree": [
        {"path": "workflows", "type": "tree"},
        {"path": "workflows/ci.yml", "type": "blob"},
        {"path": "actions/setup/action.yml", "type": "blob"},
        {"path": "CODEOWNERS", "type": "blob"},
    ]}

    def fake_get(url, token, accept="application/vnd.github+json"):
        calls.append(url)
        if url.endswith("/repos/octo/repo"):
            return json.dumps({"default_branch": "trunk"}).encode()
        if url.endswith("/git/trees/trunk"):
            return json.dumps(root_tree).encode()
        if url.endswith("/git/trees/abc123?recursive=1"):
            return json.dumps(github_tree).encode()
        assert url.startswith("https://raw.githubusercontent.com/octo/repo/trunk/"), url
        return WORKFLOW

    monkeypatch.setattr(remote, "_get", fake_get)
    fetched = fetch_repository("octo/repo", tmp_path, token="t")
    assert fetched.label == "octo/repo@trunk"
    assert fetched.files == [".github/actions/setup/action.yml", ".github/workflows/ci.yml", "action.yml"]
    assert (tmp_path / ".github" / "workflows" / "ci.yml").read_bytes() == WORKFLOW
    assert not any("recursive" in url and "trunk" in url for url in calls)  # never lists the whole repo


def test_fetch_repository_uses_the_canonical_name_of_a_moved_repository(monkeypatch, tmp_path):
    # facebook/react now answers as react/react, and its workflows call `react/react/...@main`.
    def fake_get(url, token, accept="application/vnd.github+json"):
        if url.endswith("/repos/old-org/app"):
            return json.dumps({"full_name": "new-org/app", "default_branch": "main"}).encode()
        if url.endswith("/repos/new-org/app/git/trees/main"):
            return json.dumps({"tree": []}).encode()
        raise AssertionError(url)

    monkeypatch.setattr(remote, "_get", fake_get)
    assert fetch_repository("old-org/app", tmp_path).label == "new-org/app@main"


def test_network_errors_become_remote_errors(monkeypatch):
    from http.client import IncompleteRead

    def broken(request, timeout):
        raise IncompleteRead(b"partial")

    monkeypatch.setattr(remote, "urlopen", broken)
    monkeypatch.setattr(remote.time, "sleep", lambda s: None)
    with pytest.raises(RemoteError, match="network error"):
        remote._get("https://api.github.com/x", None)


def test_token_is_not_forwarded_on_redirects(monkeypatch):
    seen = []

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self):
            return b"{}"

    def capture(request, timeout):
        seen.append(request)
        return Response()

    monkeypatch.setattr(remote, "urlopen", capture)
    remote._get("https://api.github.com/x", "secret-token")
    [request] = seen
    assert request.unredirected_hdrs.get("Authorization") == "Bearer secret-token"
    assert "Authorization" not in request.headers  # headers are what urllib copies onto a redirect
