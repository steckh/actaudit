"""What an attacker gets by running code in a job: its GITHUB_TOKEN permissions, secrets and cloud credentials."""

from __future__ import annotations

import re

from .workflow import Job, as_map
from .yamlio import walk_strings

_SECRET = re.compile(r"\bsecrets\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)", re.IGNORECASE)
_SECRET_INDEX = re.compile(r"\bsecrets\s*\[", re.IGNORECASE)
_TO_JSON_SECRETS = re.compile(r"toJSON\s*\(\s*secrets\s*\)", re.IGNORECASE)
MAX_SECRETS = 6


def _permissions(job: Job) -> object:
    if "permissions" in job.node:
        return job.node.get("permissions")
    data = job.doc.data
    return data.get("permissions") if isinstance(data, dict) and "permissions" in data else None


def token_summary(job: Job) -> str | None:
    """The job's effective GITHUB_TOKEN permissions in one line, or None for composite actions."""
    if job.composite:
        return None
    permissions = _permissions(job)
    if permissions is None:
        return ("GITHUB_TOKEN: the repository's default permissions (read-only unless the repository or "
                "organization setting allows read and write)")
    if isinstance(permissions, str):
        value = permissions.strip().lower()
        if value == "write-all":
            return "GITHUB_TOKEN: write access to everything (write-all)"
        if value == "read-all":
            return "GITHUB_TOKEN: read-only (read-all)"
        return f"GITHUB_TOKEN: {permissions}"
    scopes = as_map(permissions)
    writes = sorted(str(k) for k, v in scopes.items() if str(v).strip().lower() == "write")
    if not scopes:
        return "GITHUB_TOKEN: no permissions"
    if writes:
        return "GITHUB_TOKEN can write: " + ", ".join(writes)
    return "GITHUB_TOKEN: read-only"


def vault_names(job: Job) -> tuple[list[str], bool]:
    """Names of the repository secrets the job references, and whether it can reach every secret (toJSON,
    secrets[...], inherit). Only names are ever known: values never appear in workflow files. (The neutral
    identifier keeps code scanners' "sensitive data" name heuristics from mistaking these names for values.)"""
    names: set[str] = set()
    everything = str(job.node.get("secrets", "")).strip().lower() == "inherit"
    for _, _, value, _ in walk_strings(job.node):
        if "secrets" not in value.lower():
            continue
        names |= {name.upper() for name in _SECRET.findall(value)}
        if _TO_JSON_SECRETS.search(value) or _SECRET_INDEX.search(value):
            everything = True
    names.discard("GITHUB_TOKEN")
    return sorted(names), everything


def job_impact(job: Job, fork_restricted: bool = False) -> list[str]:
    """Human-readable lines describing what code execution in `job` is worth to an attacker."""
    if fork_restricted:
        return ["runs from forks get a read-only GITHUB_TOKEN and no secrets; the attacker still runs code on the "
                "runner and can poison caches or artifacts that later privileged jobs use"]
    lines = []
    token = token_summary(job)
    if token:
        lines.append(token)
    names, everything = vault_names(job)
    if everything:
        lines.append("secrets: every secret the repository can pass to this job")
    elif names:
        shown = ", ".join(names[:MAX_SECRETS]) + (f" (+{len(names) - MAX_SECRETS} more)" if len(names) > MAX_SECRETS
                                                  else "")
        lines.append(f"secrets: {shown}")
    permissions = _permissions(job)
    if isinstance(permissions, dict) and str(permissions.get("id-token", "")).strip().lower() == "write":
        lines.append("id-token: write, so it can request OIDC tokens and log in to any cloud account that trusts "
                     "this repository")
    elif isinstance(permissions, str) and permissions.strip().lower() == "write-all":
        lines.append("id-token: write (via write-all), so it can request OIDC tokens for cloud logins")
    return lines
