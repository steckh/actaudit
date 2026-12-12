"""Typed views over parsed workflow and composite-action documents."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .yamlio import Document, key_position, node_position, value_position


def as_map(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def as_list(value: Any) -> list:
    return value if isinstance(value, list) else []


def as_text(value: Any) -> str | None:
    """Scalar as a string (YAML booleans as `true`/`false`); None for missing values and collections."""
    if value is None or isinstance(value, (dict, list)):
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


@dataclass(frozen=True)
class UsesRef:
    raw: str
    kind: str  # "local", "docker" or "remote"
    owner: str = ""
    repo: str = ""
    subpath: str = ""
    ref: str | None = None

    @property
    def slug(self) -> str:
        return f"{self.owner}/{self.repo}".lower()

    @property
    def self_repository(self) -> bool:
        """`uses: $/path`: this repository at the running commit, never what was checked out into the workspace."""
        return self.kind == "local" and self.raw.startswith("$/")

    @property
    def name(self) -> str:
        """owner/repo[/path], lower-cased, without the ref."""
        return f"{self.slug}/{self.subpath}".lower() if self.subpath else self.slug


def parse_uses(raw: str | None) -> UsesRef | None:
    if not raw:
        return None
    value = raw.strip()
    if value == "." or value.startswith(("./", ".\\", "$/")):
        # `./x` is relative to the workspace; `$/x` (2026) is the running commit of this repository
        return UsesRef(value, "local", subpath=value[2:] if value.startswith("$/") else value)
    if value.lower().startswith("docker://"):
        return UsesRef(value, "docker")
    name, sep, ref = value.partition("@")
    parts = name.split("/")
    if len(parts) < 2 or not parts[0] or not parts[1]:
        return None
    return UsesRef(value, "remote", parts[0], parts[1], "/".join(parts[2:]), ref if sep else None)


@dataclass(eq=False)
class Step:
    doc: Document
    job: Job
    index: int
    node: dict

    @property
    def id(self) -> str | None:
        return as_text(self.node.get("id"))

    @property
    def name(self) -> str | None:
        return as_text(self.node.get("name"))

    @property
    def uses(self) -> str | None:
        return as_text(self.node.get("uses"))

    @property
    def uses_ref(self) -> UsesRef | None:
        return parse_uses(self.uses)

    @property
    def run(self) -> str | None:
        return as_text(self.node.get("run"))

    @property
    def with_(self) -> dict:
        return as_map(self.node.get("with"))

    @property
    def condition(self) -> str | None:
        return as_text(self.node.get("if"))

    @property
    def key(self) -> tuple[str, int]:
        return (self.job.id, self.index)

    def describe(self) -> str:
        for label in (self.name, self.id):
            if label:
                return f"step '{label}'"
        if self.run and self.run.strip():
            command = self.run.strip().splitlines()[0]
            return f"step `{command[:60]}{'...' if len(command) > 60 else ''}`"
        if self.uses:
            return f"step `{self.uses}`"
        return f"step #{self.index + 1}"

    def position(self, key: str | None = None) -> tuple[int, int]:
        if key is not None and key in self.node:
            return value_position(self.node, key)
        return node_position(self.node)


@dataclass(eq=False)
class Job:
    doc: Document
    id: str
    node: dict
    composite: bool = False
    steps: list[Step] = field(default_factory=list)

    @property
    def needs(self) -> list[str]:
        value = self.node.get("needs")
        if isinstance(value, str):
            return [value]
        return [str(v) for v in as_list(value) if v is not None]

    @property
    def uses(self) -> str | None:
        """The reusable workflow this job calls, if any."""
        return None if self.composite else as_text(self.node.get("uses"))

    @property
    def with_(self) -> dict:
        return as_map(self.node.get("with"))

    @property
    def condition(self) -> str | None:
        return as_text(self.node.get("if"))

    def position(self, key: str | None = None) -> tuple[int, int]:
        if key is not None and key in self.node:
            return value_position(self.node, key)
        jobs = self.doc.data.get("jobs")
        if not self.composite and isinstance(jobs, dict) and self.id in jobs:
            return key_position(jobs, self.id)
        return node_position(self.node)


def load_jobs(doc: Document) -> list[Job]:
    if doc.kind == "action":
        runs = as_map(doc.data.get("runs"))
        if str(runs.get("using", "")).strip().lower() != "composite":
            return []
        job = Job(doc, "(composite)", runs, composite=True)
        job.steps = [Step(doc, job, i, s) for i, s in enumerate(as_list(runs.get("steps"))) if isinstance(s, dict)]
        return [job]

    jobs = []
    for job_id, node in as_map(doc.data.get("jobs")).items():
        if not isinstance(node, dict) or _disabled(node.get("if")):
            continue
        job = Job(doc, str(job_id), node)
        job.steps = [Step(doc, job, i, s) for i, s in enumerate(as_list(node.get("steps"))) if isinstance(s, dict)]
        jobs.append(job)
    return jobs


def _disabled(condition: object) -> bool:
    """`if: false`: a job switched off, which never runs."""
    if condition is False:
        return True
    text = str(condition).strip().lower().replace(" ", "") if isinstance(condition, str) else ""
    return text in ("false", "${{false}}")


def ordered_jobs(jobs: list[Job]) -> list[Job]:
    """Jobs in dependency order (`needs:` first); falls back to file order on cycles or unknown names."""
    by_id = {job.id.lower(): job for job in jobs}
    done: list[Job] = []
    state: dict[str, int] = {}

    def visit(job: Job) -> None:
        key = job.id.lower()
        if state.get(key):
            return  # already placed (2) or a cycle (1)
        state[key] = 1
        for name in job.needs:
            dep = by_id.get(name.lower())
            if dep is not None:
                visit(dep)
        state[key] = 2
        done.append(job)

    for job in jobs:
        visit(job)
    return done


def triggers_of(data: dict) -> frozenset[str]:
    on = data.get("on")
    if isinstance(on, str):
        return frozenset({on.strip()})
    if isinstance(on, list):
        return frozenset(str(item).strip() for item in on if item is not None)
    if isinstance(on, dict):
        return frozenset(str(key).strip() for key in on)
    return frozenset()


def declared_inputs(data: dict, event: str) -> dict[str, str]:
    """Inputs declared under `on.<event>.inputs`, mapped (lower-cased name) to their type."""
    event_node = as_map(as_map(data.get("on")).get(event))
    declared = {}
    for name, spec in as_map(event_node.get("inputs")).items():
        kind = as_text(as_map(spec).get("type")) or "string"
        declared[str(name).lower()] = kind.strip().lower()
    return declared
