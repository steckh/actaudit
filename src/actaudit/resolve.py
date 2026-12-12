"""Optional, read-only resolution of third-party actions and reusable workflows (`--resolve-remote`).

For every `uses: owner/repo[/path]@ref` in the scanned files, the referenced `action.yml` or workflow file is
downloaded from raw.githubusercontent.com (never executed), parsed, and handed to the analysis like a local file.
That lets actaudit:

* follow attacker-controlled inputs into a third-party composite action or reusable workflow and back out
  through its outputs;
* see the actions *those* files use, so a SHA-pinned action that itself runs a mutable `@v1` is caught (AA012);
* check that a version comment next to a SHA pin (`@abc... # v4.2.0`) names a tag that points at that commit
  (AA013, with `--verify-pins`).

Everything fetched is treated as untrusted data: names and paths are validated before they become URLs or file
names, file sizes are capped, and the number of files and the depth of the dependency chain are bounded.
Downloads are cached on disk; files pinned to a full commit SHA never change, so they are cached for good.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import time
from collections import deque
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote

from .analysis import resolve_local
from .remote import API, RAW, NotFound, RateLimited, RemoteError, _get
from .workflow import UsesRef, as_text, load_jobs, parse_uses
from .yamlio import Document, LoadError, classify, load_yaml

MAX_FILES = 150
MAX_DEPTH = 4
MAX_BYTES = 512 * 1024
TTL_SECONDS = 24 * 3600

_OWNER = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
_REPO = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_REF = re.compile(r"^[A-Za-z0-9._/+-]{1,250}$")
_SEGMENT = re.compile(r"^[A-Za-z0-9._ -]{1,100}$")
FULL_SHA = re.compile(r"^[0-9a-f]{40}$")
_ANY_SHA = re.compile(r"[0-9a-f]{7,40}")  # full or abbreviated: not a tag or branch name
_PIN_COMMENT = re.compile(r"#\s*(?:tag\s*[:=]\s*)?(v?\d[0-9A-Za-z._+/-]*)")
_VERSION_TOKEN = re.compile(r"v?\d+(?:[._]\d+)*(?:[-+.][0-9A-Za-z._-]+)?")


def _comment_version(comment: str) -> str | None:
    """The version a `# v4.2.0` comment after a pin names: `v4.2.0`, `4.1.7`, `v1_5` or a branch like `v2.x`."""
    match = _PIN_COMMENT.search(comment)
    if not match:
        return None
    token = match.group(1).rstrip("._-/")
    return token if _VERSION_TOKEN.fullmatch(token) else None  # not `# 924af5f...`, a SHA repeated

Fetcher = Callable[[str], bytes]  # URL -> body; raises NotFound / RateLimited / RemoteError


def default_cache_dir() -> Path:
    if os.name == "nt" and os.environ.get("LOCALAPPDATA"):
        return Path(os.environ["LOCALAPPDATA"]) / "actaudit" / "cache"
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "actaudit"


def _safe_ref(ref: UsesRef) -> bool:
    if not (_OWNER.match(ref.owner) and _REPO.match(ref.repo) and ref.repo not in (".", "..")):
        return False
    if not ref.ref or not _REF.match(ref.ref) or ".." in ref.ref.split("/"):
        return False
    parts = [p for p in ref.subpath.split("/") if p]
    return all(_SEGMENT.match(p) and p not in (".", "..") for p in parts)


def candidates(ref: UsesRef) -> list[str]:
    """Paths inside the repository that a `uses:` value can point at."""
    sub = ref.subpath.strip("/")
    if sub.lower().endswith((".yml", ".yaml")):
        return [sub]  # a reusable workflow
    prefix = f"{sub}/" if sub else ""
    return [f"{prefix}action.yml", f"{prefix}action.yaml"]


def _key(ref: UsesRef) -> tuple[str, str, str, str]:
    return (ref.owner.lower(), ref.repo.lower(), ref.ref or "", ref.subpath.strip("/").lower())


@dataclass
class PinCheck:
    owner: str
    repo: str
    sha: str
    tag: str  # the tag (or branch) the comment names, as found: `4.1.7` is looked up as `v4.1.7` too
    tag_sha: str | None  # what the tag points at; None if the tag doesn't exist
    kind: str = "tag"  # or "branch", for comments such as `# v2.x`
    # Why the pin differs from the tag, when it does:
    release: str | None = None  # the pin is the commit of this other tag (an older or newer release)
    behind: int | None = None  # the pin is in the tag's history, this many commits behind it
    pin_missing: bool = False  # the repository has no such commit at all


@dataclass
class DependencyResolver:
    cache_dir: Path | None = None
    token: str | None = None
    fetcher: Fetcher | None = None
    max_files: int = MAX_FILES
    max_depth: int = MAX_DEPTH
    verify_pins: bool = False
    notes: list[str] = field(default_factory=list)  # warnings for the report
    documents: dict[Path, Document] = field(default_factory=dict)  # every fetched document, by cache path
    _targets: dict[tuple[str, str, str, str], Path | None] = field(default_factory=dict)
    _uses_of: dict[Path, list[tuple[str, int]]] = field(default_factory=dict)  # file -> (uses, line)
    pins: dict[tuple[str, str, str, str], PinCheck] = field(default_factory=dict)
    ref_kinds: dict[tuple[str, str, str], str] = field(default_factory=dict)  # (owner, repo, ref) -> kind
    _stopped: str | None = None

    def __post_init__(self) -> None:
        if self.cache_dir is None:  # --no-cache: a private directory that lives as long as the process
            self.cache_dir = Path(tempfile.mkdtemp(prefix="actaudit-deps-"))

    # --- fetching ---------------------------------------------------------------------

    def _download(self, url: str) -> bytes:
        if self.fetcher is not None:
            return self.fetcher(url)
        return _get(url, self.token, accept="*/*")

    def _cache_file(self, ref: UsesRef, path: str) -> Path | None:
        if self.cache_dir is None:
            return None
        ref_dir = quote(ref.ref or "", safe="")
        return self.cache_dir.joinpath("files", ref.owner.lower(), ref.repo.lower(), ref_dir, *path.split("/"))

    def _fresh(self, cached: Path, ref: UsesRef) -> bool:
        if FULL_SHA.match(ref.ref or ""):
            return True
        try:
            return time.time() - cached.stat().st_mtime < TTL_SECONDS
        except OSError:
            return False

    def _fetch_file(self, ref: UsesRef, path: str) -> Path | None:
        """Download one file (or reuse the cache). None when it doesn't exist."""
        cached = self._cache_file(ref, path)
        missing = cached.with_name(cached.name + ".missing") if cached is not None else None
        if cached is not None and cached.is_file() and self._fresh(cached, ref):
            return cached
        if missing is not None and missing.is_file() and self._fresh(missing, ref):
            return None
        url = f"{RAW}/{ref.owner}/{ref.repo}/{quote(ref.ref or '', safe='/')}/{quote(path)}"
        try:
            body = self._download(url)
        except NotFound:
            if missing is not None:
                missing.parent.mkdir(parents=True, exist_ok=True)
                missing.write_bytes(b"")
            return None
        if len(body) > MAX_BYTES:
            self.notes.append(f"skipped {ref.owner}/{ref.repo}/{path}@{ref.ref}: larger than {MAX_BYTES} bytes")
            return None
        assert cached is not None  # __post_init__ always sets a cache directory
        cached.parent.mkdir(parents=True, exist_ok=True)
        cached.write_bytes(body)
        return cached

    def _load(self, ref: UsesRef, file: Path, path: str) -> Document | None:
        try:
            data, lines = load_yaml(file)
        except LoadError as exc:
            self.notes.append(f"{ref.owner}/{ref.repo}/{path}@{ref.ref}: {exc}")
            return None
        kind = classify(file, data)
        if kind is None:
            return None
        display = f"{ref.owner}/{ref.repo}/{path}@{ref.ref}"
        return Document(file, display, kind, data, lines, root=file.parent, repository=f"{ref.owner}/{ref.repo}",
                        remote=True)

    def _resolve_ref(self, ref: UsesRef) -> Document | None:
        for path in candidates(ref):
            file = self._fetch_file(ref, path)
            if file is not None:
                return self._load(ref, file, path)
        return None

    # --- graph ------------------------------------------------------------------------

    @staticmethod
    def references(doc: Document) -> Iterator[tuple[str, int]]:
        """Every `uses:` in a document, with its line."""
        for job in load_jobs(doc):
            if job.uses:
                yield job.uses, job.position("uses")[0]
            for step in job.steps:
                if step.uses:
                    yield step.uses, step.position("uses")[0]

    def collect(self, documents: Iterable[Document]) -> list[Document]:
        """Fetch everything the documents use, breadth first. Returns the fetched documents."""
        queue: deque[tuple[Document, int]] = deque((doc, 0) for doc in documents)
        fetched: list[Document] = []
        while queue:
            doc, depth = queue.popleft()
            self._uses_of[doc.path] = list(self.references(doc))
            for uses, _line in self._uses_of[doc.path]:
                ref = parse_uses(uses)
                if ref is None or ref.kind != "remote":
                    continue
                if self.verify_pins and not doc.remote:
                    self._check_pin(ref, doc, _line)
                    self._check_ref_kind(ref)
                key = _key(ref)
                if key in self._targets:
                    continue
                self._targets[key] = None
                if not _safe_ref(ref):
                    continue
                if self._stopped:
                    continue
                if depth >= self.max_depth or len(fetched) >= self.max_files:
                    self._stop(f"stopped resolving at {len(fetched)} files / depth {depth}; some third-party "
                               "dependencies were not analyzed")
                    continue
                try:
                    found = self._resolve_ref(ref)
                except RateLimited as exc:
                    self._stop(f"{exc}; third-party dependencies after this point were not analyzed")
                    continue
                except RemoteError as exc:
                    self.notes.append(f"could not fetch {ref.raw}: {exc}")
                    continue
                if found is None:
                    self.notes.append(f"could not find an action or workflow file for `{ref.raw}`")
                    continue
                self._targets[key] = found.path
                self.documents[found.path] = found
                fetched.append(found)
                queue.append((found, depth + 1))
        return fetched

    def _stop(self, reason: str) -> None:
        if not self._stopped:
            self._stopped = reason
            self.notes.append(reason)

    def __call__(self, doc: Document, uses: str | None) -> Path | None:
        """Resolver for the analysis: local files as usual, fetched files for third-party references."""
        ref = parse_uses(uses)
        if ref is None:
            return None
        if ref.kind == "local":
            return None if doc.remote else resolve_local(doc, uses)
        if ref.kind == "remote":
            return self._targets.get(_key(ref))
        return None

    def target(self, uses: str | None) -> Document | None:
        ref = parse_uses(uses)
        if ref is None or ref.kind != "remote":
            return None
        path = self._targets.get(_key(ref))
        return self.documents.get(path) if path is not None else None

    def uses_of(self, doc: Document) -> list[tuple[str, int]]:
        return self._uses_of.get(doc.path, [])

    # --- pin verification ---------------------------------------------------------------

    def _api_json(self, url: str) -> dict:
        return json.loads(self._download(url))

    def _check_pin(self, ref: UsesRef, doc: Document, line: int) -> None:
        if not FULL_SHA.match(ref.ref or "") or not _safe_ref(ref):
            return
        tag = _comment_version(doc.line(line).partition(ref.raw)[2])
        if tag is None:
            return
        key = (ref.owner.lower(), ref.repo.lower(), ref.ref or "", tag)
        if key in self.pins or self._stopped:
            return
        pin = ref.ref or ""
        repo_api = f"{API}/repos/{ref.owner}/{ref.repo}"
        try:
            found = self._find_ref(repo_api, tag)
            if found is None:
                self.pins[key] = PinCheck(ref.owner, ref.repo, pin, tag, None)
                return
            name, kind, sha = found
            check = PinCheck(ref.owner, ref.repo, pin, name, sha, kind)
            self.pins[key] = check  # stored first: a failure while explaining a mismatch still reports it
            if sha != pin:
                self._explain_mismatch(repo_api, check)
        except RateLimited as exc:
            self._stop(f"{exc}; version comments after this point were not verified")
        except (RemoteError, ValueError, AttributeError, TypeError) as exc:
            self.notes.append(f"could not verify the `{tag}` comment for {ref.raw}: {exc}")

    def _find_ref(self, repo_api: str, name: str) -> tuple[str, str, str] | None:
        """(name, 'tag' or 'branch', commit) for the version a comment names; `4.1.7` also tries `v4.1.7`."""
        names = [name] if name.startswith("v") else [name, f"v{name}"]
        for candidate in names:
            for kind, prefix in (("tag", "tags"), ("branch", "heads")):
                try:
                    obj = self._api_json(f"{repo_api}/git/ref/{prefix}/{quote(candidate, safe='/')}").get("object", {})
                except NotFound:
                    continue
                for _ in range(3):  # annotated tags point at tag objects; follow them to the commit
                    if obj.get("type") != "tag":
                        break
                    obj = self._api_json(f"{repo_api}/git/tags/{obj.get('sha')}").get("object", {})
                return candidate, kind, as_text(obj.get("sha")) or ""
        return None

    def _explain_mismatch(self, repo_api: str, check: PinCheck) -> None:
        """Tell a stale comment (the pin is another release, or older history of the tag) from a foreign commit."""
        try:
            tags = json.loads(self._download(f"{repo_api}/tags?per_page=100"))
        except NotFound:
            tags = []
        for tag in tags if isinstance(tags, list) else []:
            if isinstance(tag, dict) and (tag.get("commit") or {}).get("sha") == check.sha:
                check.release = as_text(tag.get("name"))
                return
        try:
            compare = self._api_json(f"{repo_api}/compare/{check.tag_sha}...{check.sha}")
        except NotFound:  # unrelated histories, or no such commit
            try:
                self._download(f"{repo_api}/commits/{check.sha}")
            except NotFound:
                check.pin_missing = True
            return
        if compare.get("status") == "behind":
            check.behind = int(compare.get("behind_by") or 0)

    def pin_check(self, ref: UsesRef, doc: Document, line: int) -> PinCheck | None:
        tag = _comment_version(doc.line(line).partition(ref.raw)[2])
        if tag is None:
            return None
        return self.pins.get((ref.owner.lower(), ref.repo.lower(), ref.ref or "", tag))

    def _check_ref_kind(self, ref: UsesRef) -> None:
        """Ask GitHub whether a mutable `@ref` is a tag or a branch; the name alone doesn't say."""
        name = ref.ref or ""
        key = (ref.owner.lower(), ref.repo.lower(), name)
        if (not name or _ANY_SHA.fullmatch(name) or not _safe_ref(ref) or key in self.ref_kinds
                or self._stopped):
            return
        self.ref_kinds[key] = ""  # asked once, whatever the answer
        base = f"{API}/repos/{ref.owner}/{ref.repo}/git/ref"
        try:
            for kind, prefix in (("tag", "tags"), ("branch", "heads")):
                try:
                    self._download(f"{base}/{prefix}/{quote(name, safe='/')}")
                except NotFound:
                    continue
                self.ref_kinds[key] = kind
                return
            self.ref_kinds[key] = "missing"
        except RateLimited as exc:
            self._stop(f"{exc}; tags and branches after this point were not verified")
        except RemoteError as exc:
            self.notes.append(f"could not look up `{name}` in {ref.owner}/{ref.repo}: {exc}")

    def ref_kind(self, ref: UsesRef) -> str | None:
        """'tag', 'branch' or 'missing' when --verify-pins looked the reference up; otherwise None."""
        return self.ref_kinds.get((ref.owner.lower(), ref.repo.lower(), ref.ref or "")) or None
