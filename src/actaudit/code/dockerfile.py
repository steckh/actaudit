"""Dockerfiles: images that run as root, downloads run without verification, floating base images, and secrets
baked into image layers."""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field

from ..rules.remote_script import remote_executions
from .secrets import _secret_name, plausible

_INSTRUCTION = re.compile(r"^\s*([A-Za-z]+)\s+(.*)$")
_DIRECTIVE = re.compile(r"^\s*#\s*(?:syntax|escape|check)\s*=", re.IGNORECASE)
_NONROOT_IMAGES = re.compile(r"distroless.*:(?:[\w.-]*-)?nonroot|cgr\.dev/chainguard/|:nonroot\b|/nonroot\b|"
                             r"bitnami/|-rootless\b|-non-root\b|/node-red\b", re.IGNORECASE)
_SECRET_FILES = re.compile(r"(?:^|[\s/])(?:\.env(?:\.[\w.-]+)?|id_rsa|id_ed25519|id_ecdsa|\.npmrc|\.pypirc|"
                           r"\.netrc|credentials(?:\.json)?|\.git-credentials|[\w.-]+\.pem|[\w.-]+\.key|"
                           r"\.aws/credentials|kubeconfig|service-account[\w.-]*\.json)(?=\s|$)")
_TEMPLATE_SUFFIX = re.compile(r"\.(?:example|sample|template|dist|tpl|pub)$")


@dataclass
class Instruction:
    line: int
    keyword: str
    arguments: str


@dataclass
class Stage:
    line: int
    image: str
    name: str | None
    platform: bool = False
    users: list[tuple[int, str]] = field(default_factory=list)


@dataclass(frozen=True)
class DockerHit:
    rule: str
    line: int
    column: int
    kind: str  # AA130: no-user|root; AA131: http|https|unknown|add-url; AA132: no-tag|latest;
    #            AA133: literal|build-arg|file
    subject: str  # the image, command, URL, setting name or file
    value: str = ""  # AA133 literal: the secret


def instructions(text: str) -> list[Instruction]:
    out: list[Instruction] = []
    lines = text.splitlines()
    escape = "`" if any(re.match(r"^\s*#\s*escape\s*=\s*`", line) for line in lines[:5]) else "\\"
    current: list[str] = []
    start = 0
    for number, raw in enumerate(lines, 1):
        stripped = raw.strip()
        if not current and (not stripped or stripped.startswith("#")):
            continue
        if current and stripped.startswith("#"):
            continue  # comment lines inside a continued instruction are dropped by docker
        if not current:
            start = number
        if stripped.endswith(escape):
            current.append(stripped[:-1])
            continue
        current.append(stripped)
        match = _INSTRUCTION.match(" ".join(current))
        if match:
            out.append(Instruction(start, match.group(1).upper(), match.group(2).strip()))
        current = []
    if current:
        match = _INSTRUCTION.match(" ".join(current))
        if match:
            out.append(Instruction(start, match.group(1).upper(), match.group(2).strip()))
    return out


def _words(arguments: str) -> list[str]:
    try:
        return shlex.split(arguments, comments=False, posix=True)
    except ValueError:
        return arguments.split()


def analyze(text: str) -> list[DockerHit]:
    hits: list[DockerHit] = []
    stages: list[Stage] = []
    args: dict[str, str] = {}
    for item in instructions(text):
        keyword, arguments = item.keyword, item.arguments
        if keyword == "FROM":
            words = [w for w in _words(arguments) if not w.startswith("--")]
            platform = "--platform" in arguments
            image = words[0] if words else ""
            name = words[2] if len(words) >= 3 and words[1].lower() == "as" else None
            stages.append(Stage(item.line, image, name, platform))
            resolved = re.sub(r"\$\{?(\w+)(?::-([^}]*))?\}?", lambda m: args.get(m.group(1), m.group(2) or ""), image)
            known_stage = any(s.name and s.name.lower() == resolved.lower() for s in stages[:-1])
            if resolved and resolved.lower() != "scratch" and not known_stage and "@sha256:" not in resolved:
                tag = resolved.rsplit("/", 1)[-1]
                if ":" not in tag:
                    hits.append(DockerHit("AA132", item.line, 1, "no-tag", resolved))
                elif tag.endswith(":latest"):
                    hits.append(DockerHit("AA132", item.line, 1, "latest", resolved))
        elif keyword == "ARG":
            for word in _words(arguments):
                key, sep, value = word.partition("=")
                args.setdefault(key, value)
                if _secret_name(key):
                    if sep and value and plausible(value):
                        hits.append(DockerHit("AA133", item.line, 1, "literal", key, value))
                    else:
                        hits.append(DockerHit("AA133", item.line, 1, "build-arg", key))
        elif keyword == "ENV":
            words = _words(arguments)
            pairs = [w.partition("=") for w in words] if any("=" in w for w in words) else \
                ([(words[0], "=", " ".join(words[1:]))] if len(words) >= 2 else [])
            for key, sep, value in pairs:
                if sep and _secret_name(key) and plausible(value):
                    hits.append(DockerHit("AA133", item.line, 1, "literal", key, value))
        elif keyword in ("COPY", "ADD"):
            words = [w for w in _words(arguments) if not w.startswith("--")]
            sources = words[:-1] if len(words) > 1 else words
            if any(f.startswith("--from") for f in _words(arguments)):
                continue
            for source in sources:
                if _SECRET_FILES.search(" " + source) and not _TEMPLATE_SUFFIX.search(source):
                    hits.append(DockerHit("AA133", item.line, 1, "file", source))
                    break
            if keyword == "ADD" and "--checksum" not in arguments:
                for source in sources:
                    if source.lower().startswith(("http://", "https://")):
                        hits.append(DockerHit("AA131", item.line, 1, "add-url", source))
                        break
        elif keyword == "RUN":
            for _index, command, scheme in remote_executions(arguments.replace(" && ", " ;\n")):
                hits.append(DockerHit("AA131", item.line, 1, scheme or "unknown", command))
                break
        elif keyword == "USER" and stages:
            stages[-1].users.append((item.line, _words(arguments)[0] if _words(arguments) else ""))
    if stages:
        final = stages[-1]
        user = _effective_user(final, stages)
        if user is None and not _NONROOT_IMAGES.search(final.image) and final.image.lower() != "scratch":
            hits.append(DockerHit("AA130", final.line, 1, "no-user", final.image))
        elif user is not None and user[1].split(":")[0] in ("root", "0"):
            hits.append(DockerHit("AA130", user[0], 1, "root", final.image))
    return hits


def _effective_user(stage: Stage, stages: list[Stage]) -> tuple[int, str] | None:
    """The last USER of `stage`, or of the earlier stage it is built from."""
    seen: set[int] = set()
    while True:
        if stage.users:
            return stage.users[-1]
        parent = next((s for s in stages if s.name and s.name.lower() == stage.image.lower()), None)
        if parent is None or id(parent) in seen:
            return None
        seen.add(id(parent))
        stage = parent
