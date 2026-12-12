"""Credentials written into workflow files: finding them, and keeping them out of actaudit's own output.

AA010 reports them. Every line actaudit quotes from a scanned file goes through `Document.quote`, which masks
them, so no report, log or SARIF upload repeats a leaked credential in full.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from .yamlio import walk_strings

TOKEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("GitHub personal access token", re.compile(r"\bghp_[A-Za-z0-9]{36}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{82}\b")),
    ("GitHub app/OAuth token", re.compile(r"\bgh[ousr]_[A-Za-z0-9]{36}\b")),
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("npm token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("PyPI token", re.compile(r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}")),
    ("private key", re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----")),
)
_SECRET_NAME = re.compile(
    r"(?:^|[_-])(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret)$",
    re.IGNORECASE,
)
_NOT_A_SECRET = re.compile(r"^(?:true|false|null|none|\$[\w{]|\*+$)", re.IGNORECASE)


def looks_random(value: str) -> bool:
    """Placeholders like `password` or `no-authentication` aren't worth reporting; `hunter2hunter2` is."""
    if any(c.isspace() for c in value):
        return False
    classes = sum((any(c.islower() for c in value), any(c.isupper() for c in value),
                   any(c.isdigit() for c in value), any(not c.isalnum() for c in value)))
    has_digit_and_letter = any(c.isdigit() for c in value) and any(c.isalpha() for c in value)
    return has_digit_and_letter or (len(value) >= 20 and classes >= 3)


def redact(value: str) -> str:
    return value[:6] + "..." if len(value) > 6 else "..."


@dataclass(frozen=True)
class Credential:
    parent: Any
    key: Any
    needle: str               # text to locate in the source line
    secret: str               # what to show, redacted, in the message
    label: str | None         # token type for a recognised format; None for a literal found by setting name
    container_password: bool = False
    hidden: tuple[str, ...] = ()  # every piece of source text to mask when quoting


# A cheap first look: every TOKEN_PATTERNS match contains one of these.
_TOKEN_HINT = re.compile(r"ghp_|github_pat_|gh[ousr]_|AKIA|ASIA|xox[abprs]-|npm_|pypi-|-----BEGIN ")


def find_credentials(data: Any) -> Iterator[Credential]:
    for parent, key, value, path in walk_strings(data):
        matched = False
        for label, pattern in TOKEN_PATTERNS if _TOKEN_HINT.search(value) else ():
            for match in pattern.finditer(value):
                matched = True
                hidden: tuple[str, ...] = (match.group(),)
                if label == "private key":  # the key body follows the header line
                    hidden += tuple(line.strip() for line in value.splitlines() if len(line.strip()) >= 8)
                yield Credential(parent, key, match.group(), match.group(), label, hidden=hidden)
        if matched or "${{" in value:
            continue
        if not isinstance(key, str):
            continue
        container_password = key == "password" and len(path) >= 2 and path[-2] == "credentials"
        secret_name = len(path) >= 2 and path[-2] in ("env", "with") and _SECRET_NAME.search(key)
        if not (container_password or secret_name):
            continue
        literal = value.strip()
        if len(literal) >= 8 and not _NOT_A_SECRET.match(literal) and looks_random(literal):
            lines = tuple(line.strip() for line in literal.splitlines() if line.strip())
            yield Credential(parent, key, lines[0], literal, None, container_password, hidden=lines)


def mask(text: str, secrets: frozenset[str]) -> str:
    """`text` with every credential in `secrets` redacted, longest first so overlapping ones stay masked."""
    for secret in sorted(secrets, key=len, reverse=True):
        if secret in text:
            text = text.replace(secret, redact(secret))
    return text
