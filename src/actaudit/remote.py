"""Read-only fetching of a public repository's workflow and action files from GitHub."""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass
from http.client import IncompleteRead
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote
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

    @property
    def label(self) -> str:
        return f"{self.owner}/{self.repo}@{self.ref}"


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


def fetch_repository(spec: str, dest: Path, token: str | None = None) -> FetchedRepository:
    """Download `.github/workflows/*`, composite actions under `.github/`, and a root `action.yml`.

    Only the root directory and the `.github` subtree are listed, so this costs three small API calls
    even for very large monorepos.
    """
    owner, repo, ref = parse_spec(spec)
    token = token or os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    meta = json.loads(_get(f"{API}/repos/{owner}/{repo}", token))
    # A transferred or renamed repository answers under its new name (facebook/react -> react/react); its
    # workflows refer to themselves by that name, and actaudit trusts references to the scanned repository.
    canonical = _SPEC.match(str(meta.get("full_name") or ""))
    if canonical:
        owner, repo = canonical.group("owner"), canonical.group("repo")
    ref = ref or meta.get("default_branch") or "main"
    trees = f"{API}/repos/{owner}/{repo}/git/trees"
    top = json.loads(_get(f"{trees}/{quote(ref, safe='')}", token))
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

    root = dest.resolve()
    for path in paths:
        target = root.joinpath(*path.split("/")).resolve()
        if root not in target.parents:
            continue
        data = _get(f"{RAW}/{owner}/{repo}/{quote(ref)}/{quote(path)}", token, accept="*/*")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    return FetchedRepository(owner, repo, ref, paths, truncated)
