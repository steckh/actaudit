from __future__ import annotations

import re
from collections.abc import Iterator

from ..analysis import Analysis
from ..models import Confidence, Finding, Severity
from ..yamlio import locate_in, walk_strings
from .base import Options, Rule, RuleInfo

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


class HardcodedSecret(Rule):
    info = RuleInfo(
        id="AA010",
        name="hardcoded-secret",
        title="Credential written into the workflow",
        default_severity=Severity.HIGH,
        summary="A token, key or password appears in the workflow file instead of in encrypted secrets.",
        hint="Rotate the credential now (it is in git history), store it as a secret and use `${{ secrets.NAME }}`.",
        description=(
            "Workflow files are readable by anyone who can read the repository, and stay in git history after the "
            "line is deleted. Literal credentials are also not masked in logs. actaudit looks for well-known token "
            "formats (GitHub, AWS, Slack, npm, PyPI, private keys) anywhere in the file, and for literal values "
            "assigned to `env:`/`with:` keys and container credentials whose names say they are secret."
        ),
        remediation=(
            "1. Revoke or rotate the credential; deleting the line does not remove it from history.\n"
            "2. Store the new value as an encrypted secret and reference it:\n\n"
            "```yaml\n"
            "env:\n"
            "  API_TOKEN: ${{ secrets.API_TOKEN }}\n"
            "```\n\n"
            "Prefer OpenID Connect (e.g. `aws-actions/configure-aws-credentials` with `role-to-assume`) over "
            "long-lived cloud keys."
        ),
        references=(
            "https://docs.github.com/en/actions/security-for-github-actions/security-guides/using-secrets-in-github-actions",
        ),
    )

    def check(self, analysis: Analysis, options: Options) -> Iterator[Finding]:
        doc = analysis.doc
        for parent, key, value, path in walk_strings(doc.data):
            matched = False
            for label, pattern in TOKEN_PATTERNS:
                for match in pattern.finditer(value):
                    matched = True
                    article = "An" if label[0].lower() in "aeiou" else "A"
                    yield self.finding(
                        doc, locate_in(doc, parent, key, match.group()), Severity.HIGH,
                        f"{article} {label} (`{redact(match.group())}`) is hardcoded in the workflow; anyone "
                        "who can read the repository or its history can use it.",
                    )
            if matched or "${{" in value:
                continue
            literal = value.strip()
            if not isinstance(key, str) or len(literal) < 8 or _NOT_A_SECRET.match(literal) \
                    or not looks_random(literal):
                continue
            container_password = key == "password" and len(path) >= 2 and path[-2] == "credentials"
            secret_name = len(path) >= 2 and path[-2] in ("env", "with") and _SECRET_NAME.search(key)
            if container_password or secret_name:
                yield self.finding(
                    doc, locate_in(doc, parent, key, literal.splitlines()[0]),
                    Severity.HIGH if container_password else Severity.MEDIUM,
                    f"`{key}` is set to a literal value (`{redact(literal)}`) instead of a secret reference.",
                    confidence=Confidence.HIGH if container_password else Confidence.MEDIUM,
                    confidence_reason="" if container_password else
                    "matched by the setting's name and the value's shape, not a known token format",
                )
