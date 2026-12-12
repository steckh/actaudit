from __future__ import annotations

from collections.abc import Iterator

from ..analysis import Analysis
from ..credentials import find_credentials, redact
from ..models import Confidence, Finding, Severity
from ..yamlio import locate_in
from .base import Options, Rule, RuleInfo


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
        for cred in find_credentials(doc.data):
            where = locate_in(doc, cred.parent, cred.key, cred.needle)
            if cred.label is not None:
                article = "An" if cred.label[0].lower() in "aeiou" else "A"
                yield self.finding(
                    doc, where, Severity.HIGH,
                    f"{article} {cred.label} (`{redact(cred.secret)}`) is hardcoded in the workflow; anyone "
                    "who can read the repository or its history can use it.",
                )
            else:
                yield self.finding(
                    doc, where, Severity.HIGH if cred.container_password else Severity.MEDIUM,
                    f"`{cred.key}` is set to a literal value (`{redact(cred.secret)}`) instead of a secret reference.",
                    confidence=Confidence.HIGH if cred.container_password else Confidence.MEDIUM,
                    confidence_reason="" if cred.container_password else
                    "matched by the setting's name and the value's shape, not a known token format",
                )
