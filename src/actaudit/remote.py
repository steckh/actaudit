"""Read-only fetching of a public repository's workflow and action files from GitHub."""

from __future__ import annotations

import json
import os
import re
import tarfile
import time
import zlib
from dataclasses import dataclass
from http.client import IncompleteRead
from pathlib import Path, PurePosixPath
from urllib.error import HTTPError, URLError
from urllib.parse import quote, unquote
from urllib.request import Request, urlopen

from . import __version__

API = "https://api.github.com"
RAW = "https://raw.githubusercontent.com"
MAX_FILES = 300
_SPEC = re.compile(
    r"^(?:https?://github\.com/)?(?P<owner>[A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/(?P<repo>[A-Za-z0-9_.-]+?)"
    r"(?:\.git)?(?:@(?P<ref>[^\s]+))?/?$"
)
_SKIP = {"node_modules", "vendor", "dist", "build"}
# A link to a repository on github.com, as copied from a browser or a clone command.
_URL = re.compile(
    r"^(?:(?:https?://)?(?:www\.)?github\.com/|git@github\.com:|ssh://git@github\.com/)(?P<rest>[^\s]+)$",
    re.IGNORECASE,
)
_MAX_REF_GUESSES = 6  # `/tree/a/b/c`: the ref is `a`, `a/b` or `a/b/c`; each guess costs one API call


class RemoteError(Exception):
    pass


class NotFound(RemoteError):
    pass


class RateLimited(RemoteError):
    pass


@dataclass
class FetchedRepository:
    owner: str
    repo: str
    ref: str
    files: list[str]
    truncated: bool = False

    focus: str | None = None  # the file a `/blob/` link pointed at
    pull: int | None = None

    @property
    def label(self) -> str:
        if self.pull is not None:
            return f"{self.owner}/{self.repo} pull request #{self.pull} ({self.ref[:12]})"
        return f"{self.owner}/{self.repo}@{self.ref}"


@dataclass(frozen=True)
class Target:
    """What to fetch: a repository, and optionally where in it (from `OWNER/REPO@REF` or a github.com link)."""
    owner: str
    repo: str
    refs: tuple[str, ...] = ()  # candidate refs, tried in order; none means the default branch
    tail: tuple[str, ...] = ()  # `/tree/` or `/blob/` segments: a ref, possibly followed by a path
    blob: bool = False
    pull: int | None = None


def is_github_link(text: str) -> bool:
    return bool(_URL.match(text.strip()))


def parse_target(spec: str) -> Target:
    """`OWNER/REPO[@REF]`, or a github.com link to a repository, branch, tag, commit, file or pull request."""
    text = spec.strip()
    match = _URL.match(text)
    if not match:
        owner, repo, ref = parse_spec(text)
        return Target(owner, repo, (ref,) if ref else ())
    rest = re.split(r"[?#]", match.group("rest"), maxsplit=1)[0].strip("/")
    parts = [unquote(part) for part in rest.split("/") if part]
    if len(parts) < 2:
        raise RemoteError(f"{spec!r} doesn't name a repository; expected https://github.com/OWNER/REPO")
    owner, repo, _ = parse_spec(f"{parts[0]}/{parts[1].removesuffix('.git')}")
    kind, more = (parts[2].lower(), parts[3:]) if len(parts) > 2 else ("", [])
    if any(part in (".", "..") or "\\" in part for part in more):
        raise RemoteError(f"unexpected path in {spec!r}")
    if kind in ("tree", "blob") and more:
        return Target(owner, repo, tail=tuple(more), blob=kind == "blob")
    if kind == "commit" and more:
        return Target(owner, repo, (more[0],))
    if kind == "releases" and len(more) > 1 and more[0] == "tag":
        return Target(owner, repo, ("/".join(more[1:]),))
    if kind == "pull" and more and more[0].isdigit():
        return Target(owner, repo, pull=int(more[0]))
    return Target(owner, repo)  # the repository's front page, issues, actions, ...: its default branch


def parse_spec(spec: str) -> tuple[str, str, str | None]:
    match = _SPEC.match(spec.strip())
    if not match:
        raise RemoteError(f"expected OWNER/REPO or OWNER/REPO@REF, got {spec!r}")
    return match.group("owner"), match.group("repo"), match.group("ref")


def wanted(path: str) -> bool:
    parts = path.split("/")
    if any(part in ("", ".", "..") or ":" in part or "\\" in part for part in parts):
        return False  # never write outside the destination directory
    if len(parts) == 3 and parts[:2] == [".github", "workflows"]:
        return parts[2].lower().endswith((".yml", ".yaml"))
    return parts[-1].lower() in ("action.yml", "action.yaml") and not _SKIP.intersection(parts)


def _get(url: str, token: str | None, accept: str = "application/vnd.github+json", attempts: int = 3) -> bytes:
    request = Request(url, headers={
        "Accept": accept,
        "User-Agent": f"actaudit/{__version__}",
        "X-GitHub-Api-Version": "2022-11-28",
    })
    if token:  # unredirected: urllib would otherwise forward it to wherever a redirect points
        request.add_unredirected_header("Authorization", f"Bearer {token}")
    for attempt in range(1, attempts + 1):
        try:
            with urlopen(request, timeout=30) as response:  # only fixed https:// hosts are requested
                return response.read()
        except HTTPError as exc:
            if exc.code in (404, 422):  # 422: "No commit found for SHA"
                hint = "is the repository public and the ref spelled correctly?"
                raise NotFound(f"not found: {url} ({hint})") from exc
            if exc.code == 429 or (exc.code == 403 and exc.headers.get("X-RateLimit-Remaining") == "0"):
                raise RateLimited("GitHub API rate limit reached; set GITHUB_TOKEN to raise the limit") from exc
            if exc.code < 500 or attempt == attempts:
                raise RemoteError(f"GitHub answered HTTP {exc.code} for {url}") from exc
        except (URLError, IncompleteRead, TimeoutError, ConnectionError) as exc:
            if attempt == attempts:
                reason = getattr(exc, "reason", None) or type(exc).__name__
                raise RemoteError(f"network error fetching {url}: {reason}") from exc
        time.sleep(attempt)  # transient failure: back off and retry
    raise AssertionError("unreachable")


MAX_DOWNLOAD = 200 * 1024 * 1024  # compressed bytes of a whole-repository archive
MAX_CODE_FILES = 20_000


class _Capped:
    """A response that ends after `limit` bytes; `hit` says whether it did."""

    def __init__(self, response, limit: int) -> None:
        self.response, self.left, self.hit = response, limit, False

    def read(self, size: int = -1) -> bytes:
        if self.left <= 0:
            self.hit = True
            return b""
        data = self.response.read(self.left if size is None or size < 0 else min(size, self.left))
        self.left -= len(data)
        return data


def _open(url: str, token: str | None):
    request = Request(url, headers={"Accept": "application/vnd.github+json", "User-Agent": f"actaudit/{__version__}",
                                    "X-GitHub-Api-Version": "2022-11-28"})
    if token:  # unredirected: the archive is served from codeload.github.com, which must not get it
        request.add_unredirected_header("Authorization", f"Bearer {token}")
    return urlopen(request, timeout=60)  # only fixed https:// hosts are requested


def code_path(path: str) -> bool:
    """A file worth extracting from a repository archive for the code rules (or a workflow)."""
    from .code.sources import SKIP_DIRS
    from .code.sources import wanted as wanted_source

    parts = path.split("/")
    if any(part in ("", ".", "..") or ":" in part or "\\" in part for part in parts):
        return False  # never write outside the destination directory
    if wanted(path):
        return True
    return not SKIP_DIRS.intersection(parts[:-1]) and wanted_source(PurePosixPath(path))


def _download_archive(owner: str, repo: str, ref: str, root: Path, token: str | None) -> tuple[list[str], bool]:
    """Extract the repository at `ref` into `root`: text files of the kinds actaudit checks, within size limits."""
    from .code.sources import MAX_BYTES

    paths: list[str] = []
    truncated = False
    url = f"{API}/repos/{owner}/{repo}/tarball/{quote(ref, safe='')}"
    try:
        response = _open(url, token)
    except HTTPError as exc:
        if exc.code in (404, 422):
            raise NotFound(f"not found: {url}") from exc
        if exc.code == 429 or (exc.code == 403 and exc.headers.get("X-RateLimit-Remaining") == "0"):
            raise RateLimited("GitHub API rate limit reached; set GITHUB_TOKEN to raise the limit") from exc
        raise RemoteError(f"GitHub answered HTTP {exc.code} for {url}") from exc
    except (URLError, TimeoutError, ConnectionError) as exc:
        raise RemoteError(f"network error fetching {url}: {getattr(exc, 'reason', None) or exc}") from exc
    with response:
        reader = _Capped(response, MAX_DOWNLOAD)
        try:
            with tarfile.open(fileobj=reader, mode="r|gz") as archive:
                for member in archive:
                    if len(paths) >= MAX_CODE_FILES:
                        truncated = True
                        break
                    if not member.isreg() or member.size > MAX_BYTES:
                        continue
                    path = member.name.split("/", 1)[1] if "/" in member.name else ""
                    if not path or not code_path(path):
                        continue
                    target = root.joinpath(*path.split("/")).resolve()
                    if root not in target.parents:
                        continue
                    handle = archive.extractfile(member)
                    if handle is None:
                        continue
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(handle.read())
                    paths.append(path)
        except (tarfile.TarError, EOFError, zlib.error, OSError) as exc:
            if not reader.hit:
                raise RemoteError(f"could not read the archive of {owner}/{repo}: {exc}") from exc
            truncated = True
        truncated = truncated or reader.hit
    return sorted(paths), truncated


def fetch_repository(spec: str, dest: Path, token: str | None = None, *, code: bool = False) -> FetchedRepository:
    """Download `.github/workflows/*`, composite actions under `.github/`, and a root `action.yml`; with `code`,
    every file the code rules check (one archive download, up to MAX_DOWNLOAD bytes and MAX_CODE_FILES files).

    `spec` is `OWNER/REPO[@REF]` or a github.com link (see `parse_target`). Without `code`, only the root
    directory and the `.github` subtree are listed, so this costs three small API calls even for big monorepos.
    """
    where = parse_target(spec)
    owner, repo = where.owner, where.repo
    token = token or os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    meta = json.loads(_get(f"{API}/repos/{owner}/{repo}", token))
    # A transferred or renamed repository answers under its new name (facebook/react -> react/react); its
    # workflows refer to themselves by that name, and actaudit trusts references to the scanned repository.
    canonical = _SPEC.match(str(meta.get("full_name") or ""))
    if canonical:
        owner, repo = canonical.group("owner"), canonical.group("repo")
    trees = f"{API}/repos/{owner}/{repo}/git/trees"
    focus = None
    if where.pull is not None:
        # the pull request's head commit, which the base repository keeps even when it comes from a fork
        pull = json.loads(_get(f"{API}/repos/{owner}/{repo}/pulls/{where.pull}", token))
        candidates = [str((pull.get("head") or {}).get("sha") or "")]
    elif where.tail:
        candidates = ["/".join(where.tail[:n]) for n in range(1, min(len(where.tail), _MAX_REF_GUESSES) + 1)]
    else:
        candidates = list(where.refs) or [str(meta.get("default_branch") or "main")]
    top, ref = None, candidates[-1]
    for index, candidate in enumerate(candidates):
        try:
            top = json.loads(_get(f"{trees}/{quote(candidate, safe='')}", token))
        except NotFound:
            if index == len(candidates) - 1:
                raise NotFound(f"{owner}/{repo} has no branch, tag or commit {candidate!r}") from None
            continue
        ref = candidate
        if where.blob:
            focus = "/".join(where.tail[index + 1:]) or None
        break
    root = dest.resolve()
    if code:
        paths, truncated = _download_archive(owner, repo, ref, root, token)
        return FetchedRepository(owner, repo, ref, paths, truncated, focus=focus, pull=where.pull)
    candidates = [e["path"] for e in top.get("tree", []) if e.get("type") == "blob"]
    truncated = bool(top.get("truncated"))
    github = next((e for e in top.get("tree", []) if e.get("type") == "tree" and e.get("path") == ".github"), None)
    if github is not None:
        sub = json.loads(_get(f"{trees}/{github['sha']}?recursive=1", token))
        candidates += [f".github/{e['path']}" for e in sub.get("tree", []) if e.get("type") == "blob"]
        truncated = truncated or bool(sub.get("truncated"))
    paths = sorted(p for p in candidates if wanted(p))
    truncated = truncated or len(paths) > MAX_FILES
    paths = paths[:MAX_FILES]

    for path in paths:
        target = root.joinpath(*path.split("/")).resolve()
        if root not in target.parents:
            continue
        data = _get(f"{RAW}/{owner}/{repo}/{quote(ref)}/{quote(path)}", token, accept="*/*")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    return FetchedRepository(owner, repo, ref, paths, truncated, focus=focus, pull=where.pull)
