"""A security overview of the scanned files: entry points, privileges, runners, secrets and dependency pinning.

These are facts read from the files, not findings: they show what an attacker would look at first, so a reviewer
can judge the findings in context.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field

from .analysis import Analysis
from .impact import secret_names, token_summary
from .models import Finding, Severity
from .rules.self_hosted import _self_hosted
from .rules.unpinned_uses import FIRST_PARTY_OWNERS, ref_name_kind
from .taint import ANYONE_PRIVILEGED, FORK_RESTRICTED
from .workflow import as_map, as_text, parse_uses

_FULL_SHA = re.compile(r"^[0-9a-f]{40}$")

PINNING_KINDS = ("commit SHA", "version tag", "branch or other ref", "local", "image digest", "image tag")


@dataclass
class FilePosture:
    path: str
    kind: str  # "workflow" or "action"
    triggers: list[str]
    outsider_triggers: list[str]  # events someone outside the repository can cause
    permissions: str  # the workflow-level `permissions:`, summarized
    write_jobs: list[str]  # "job: what it can write", for jobs whose token can write
    self_hosted: list[str]  # jobs on self-hosted runners
    secret_names: list[str]  # names from `secrets.NAME` references, never values
    all_secrets: bool  # `secrets: inherit`, `toJSON(secrets)` or `secrets[...]`: every secret is reachable
    findings: Counter = field(default_factory=Counter)  # by Severity

    @property
    def worst(self) -> Severity | None:
        return max(self.findings, default=None)


@dataclass
class Dependency:
    reference: str
    kind: str  # one of PINNING_KINDS
    first_party: bool
    where: str  # "path:line"


@dataclass
class Posture:
    files: list[FilePosture]
    dependencies: list[Dependency]

    @property
    def entry_points(self) -> list[FilePosture]:
        return [f for f in self.files if f.outsider_triggers]

    def pinning(self) -> Counter:
        return Counter(d.kind for d in self.dependencies)

    @property
    def unpinned_third_party(self) -> list[Dependency]:
        return [d for d in self.dependencies
                if not d.first_party and d.kind in ("version tag", "branch or other ref", "image tag")]


def _summarize_permissions(data: dict) -> str:
    if "permissions" not in data:
        return "not set (repository default)"
    value = data.get("permissions")
    if isinstance(value, str):
        return value
    scopes = as_map(value)
    if not scopes:
        return "none"
    writes = sorted(str(k) for k, v in scopes.items() if str(v).strip().lower() == "write")
    return "can write: " + ", ".join(writes) if writes else "read-only"


def _pin_kind(ref: str | None) -> str:
    if ref and _FULL_SHA.match(ref):
        return "commit SHA"
    if ref and ref_name_kind(ref) == "tag":
        return "version tag"
    return "branch or other ref"


def _image_kind(image: str) -> str:
    return "image digest" if "@sha256:" in image else "image tag"


def _dependencies(analysis: Analysis) -> list[Dependency]:
    doc = analysis.doc
    out: list[Dependency] = []

    def add(reference: str, kind: str, first_party: bool, line: int) -> None:
        out.append(Dependency(reference, kind, first_party, f"{doc.display}:{line}"))

    for job in analysis.jobs:
        sources = [(job.uses, job.position("uses")[0])] if job.uses else []
        sources += [(step.uses, step.position("uses")[0]) for step in job.steps if step.uses]
        for raw, line in sources:
            ref = parse_uses(raw)
            if ref is None or "${{" in raw:
                continue
            if ref.kind == "local":
                add(raw, "local", True, line)
            elif ref.kind == "docker":
                add(raw, _image_kind(raw), False, line)
            else:
                add(raw, _pin_kind(ref.ref), ref.owner.lower() in FIRST_PARTY_OWNERS, line)
        if job.composite:
            continue
        images = [as_map(job.node.get("container")).get("image") or job.node.get("container")]
        images += [as_map(service).get("image") for service in as_map(job.node.get("services")).values()]
        for image in images:
            text = as_text(image) if not isinstance(image, dict) else None
            if text and "${{" not in text:
                add(text, _image_kind(text), False, job.position()[0])
    return out


def _file_posture(analysis: Analysis, findings: list[Finding]) -> FilePosture:
    doc = analysis.doc
    triggers = sorted(analysis.own_triggers)
    referenced: set[str] = set()
    everything = False
    write_jobs, self_hosted = [], []
    for job in analysis.jobs:
        names, all_of_them = secret_names(job)
        referenced |= set(names)
        everything |= all_of_them
        token = token_summary(job) or ""
        if "can write" in token or "write-all" in token:
            write_jobs.append(f"{job.id}: {token.split(': ', 1)[-1]}")
        if not job.composite and _self_hosted(job):
            self_hosted.append(job.id)
    data = doc.data if isinstance(doc.data, dict) else {}
    return FilePosture(
        path=doc.display,
        kind=doc.kind,
        triggers=triggers,
        outsider_triggers=sorted(set(triggers) & (ANYONE_PRIVILEGED | FORK_RESTRICTED)),
        permissions=_summarize_permissions(data) if doc.kind == "workflow" else "set by the calling workflow",
        write_jobs=write_jobs,
        self_hosted=self_hosted,
        secret_names=sorted(referenced),
        all_secrets=everything,
        findings=Counter(f.severity for f in findings if f.location.path == doc.display),
    )


def build_posture(analyses: list[Analysis], findings: list[Finding]) -> Posture:
    ordered = sorted(analyses, key=lambda a: a.doc.display)
    files = [_file_posture(a, findings) for a in ordered]
    dependencies = [d for a in ordered for d in _dependencies(a)]
    return Posture(files, dependencies)


def privileged(triggers: list[str]) -> list[str]:
    """The triggers in the list that run with secrets and a writable token even when an outsider causes them."""
    return [t for t in triggers if t in ANYONE_PRIVILEGED]
