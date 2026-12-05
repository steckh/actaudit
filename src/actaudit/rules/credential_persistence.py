from __future__ import annotations

import re
from collections.abc import Iterator

from ..analysis import Analysis
from ..models import Confidence, Finding, Severity
from ..workflow import Step, as_text
from .base import Options, Rule, RuleInfo

_VERSION = re.compile(r"v(\d+)(?:\.(\d+))?(?:\.\d+)?")
_WORKSPACE = re.compile(r"\$\{\{\s*github\.workspace\s*\}\}|\$\{?GITHUB_WORKSPACE\}?", re.IGNORECASE)


def _normalize(path: str) -> str:
    path = _WORKSPACE.sub(".", path.strip().strip("'\""))
    path = path.replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    path = path.rstrip("/")
    return "" if path in (".", "") else path


def _covers(upload: str, checkout_dir: str) -> bool:
    """Does an upload-artifact path include the `.git` directory of a checkout in `checkout_dir`?"""
    upload = _normalize(upload)
    if upload in ("", "*", "**", "**/*") or upload.startswith(".git") or "/.git" in upload:
        return True
    return bool(checkout_dir) and upload in (
        checkout_dir, f"{checkout_dir}/*", f"{checkout_dir}/**", f"{checkout_dir}/**/*"
    )


def _hidden_files(ref: str | None) -> str:
    """Whether this upload-artifact version includes hidden files by default: "yes", "no" or "unknown"."""
    match = _VERSION.fullmatch(ref or "")
    if not match:
        return "unknown"
    major, minor = int(match.group(1)), match.group(2)
    if major < 4 or (major == 4 and minor is not None and int(minor) < 4):
        return "yes"
    return "no"


class CredentialPersistence(Rule):
    info = RuleInfo(
        id="AA009",
        name="credential-persistence",
        title="Checkout credentials uploaded as an artifact",
        default_severity=Severity.HIGH,
        summary="actions/checkout leaves the GITHUB_TOKEN in `.git/config`, and a later upload-artifact step "
                "publishes the directory that contains it (\"ArtiPACKED\").",
        hint="Set `persist-credentials: false` on actions/checkout and upload only the build output directory.",
        description=(
            "By default actions/checkout writes the job's GITHUB_TOKEN into `.git/config` so later steps can push. "
            "Uploading the checkout directory as an artifact (`path: .`) publishes that file, and on public "
            "repositories anyone can download artifacts, often while the job is still running and the token is "
            "valid. upload-artifact v4.4.0 and later skip hidden files by default, which covers `.git`, unless "
            "`include-hidden-files: true` is set."
        ),
        remediation=(
            "```yaml\n"
            "- uses: actions/checkout@<sha>\n"
            "  with:\n"
            "    persist-credentials: false\n"
            "- uses: actions/upload-artifact@<sha>\n"
            "  with:\n"
            "    name: dist\n"
            "    path: dist/\n"
            "```"
        ),
        references=("https://unit42.paloaltonetworks.com/github-repo-artifacts-leak-tokens/",),
    )

    def check(self, analysis: Analysis, options: Options) -> Iterator[Finding]:
        for job in analysis.jobs:
            checkouts: list[tuple[Step, str]] = []
            for step in job.steps:
                ref = step.uses_ref
                if ref is None or ref.kind != "remote":
                    continue
                if ref.slug == "actions/checkout":
                    persist = (as_text(step.with_.get("persist-credentials")) or "true").strip().lower()
                    if persist != "false":
                        checkouts.append((step, _normalize(as_text(step.with_.get("path")) or "")))
                elif ref.slug == "actions/upload-artifact" and checkouts:
                    yield from self._upload(analysis, step, ref.ref, checkouts)

    def _upload(self, analysis: Analysis, step: Step, version: str | None,
                checkouts: list[tuple[Step, str]]) -> Iterator[Finding]:
        paths = [p for p in (as_text(step.with_.get("path")) or "").splitlines()
                 if p.strip() and not p.strip().startswith("!")]
        covered = next((c for c in checkouts for p in paths if _covers(p, c[1])), None)
        if covered is None:
            return
        include_hidden = (as_text(step.with_.get("include-hidden-files")) or "").strip().lower() == "true"
        default = _hidden_files(version)
        checkout_step = covered[0]
        details = [f"token persisted by: {checkout_step.describe()} (line {checkout_step.position()[0]})"]
        if include_hidden or default == "yes":
            severity = Severity.HIGH
            reason = ("`include-hidden-files: true` includes `.git`" if include_hidden
                      else f"upload-artifact `{version}` includes hidden files such as `.git`")
        elif default == "unknown":
            severity = Severity.MEDIUM
            reason = "check that this upload-artifact version is v4.4.0 or later, which excludes hidden files"
        else:
            return
        yield self.finding(
            analysis.doc, step.position("uses"), severity,
            f"This artifact contains the checkout directory, and {reason}; the GITHUB_TOKEN that actions/checkout "
            "stored in `.git/config` is published with it.",
            details,
            confidence=Confidence.HIGH if severity is Severity.HIGH else Confidence.MEDIUM,
            confidence_reason="" if severity is Severity.HIGH else
            "the upload-artifact version behind this commit SHA isn't known",
        )
