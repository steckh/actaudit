from __future__ import annotations

from collections import Counter
from collections.abc import Iterator

from ..analysis import Analysis
from ..expressions import Call, Index, Literal, context_path, try_parse, walk
from ..models import Finding, Severity
from ..workflow import as_text, parse_uses
from ..yamlio import locate_in, walk_strings
from .base import Options, Rule, RuleInfo, expressions_in


class SecretsExposure(Rule):
    info = RuleInfo(
        id="AA007",
        name="secrets-exposure",
        title="All secrets exposed at once",
        default_severity=Severity.HIGH,
        summary="`toJSON(secrets)`, dynamic `secrets[...]` lookups, or `secrets: inherit` hand more secrets to a "
                "step or workflow than it needs.",
        hint="Reference each secret by name, and pass reusable workflows only the secrets they use.",
        description=(
            "`${{ toJSON(secrets) }}` serializes every secret the workflow can see, including organization "
            "secrets, into one string; one log line, artifact or compromised step then leaks all of them. "
            "Dynamic lookups like `secrets[format('TOKEN_{0}', matrix.env)]` hide which secrets are used and make "
            "the workflow load all of them. `secrets: inherit` gives a reusable workflow every secret the caller "
            "has, which is risky when that workflow lives in another repository you don't control."
        ),
        remediation=(
            "Name the secrets each step needs:\n\n"
            "```yaml\n"
            "jobs:\n"
            "  publish:\n"
            "    uses: org/shared/.github/workflows/publish.yml@<sha>\n"
            "    secrets:\n"
            "      npm-token: ${{ secrets.NPM_TOKEN }}\n"
            "```"
        ),
        references=(
            "https://docs.github.com/en/actions/security-for-github-actions/security-guides/using-secrets-in-github-actions",
        ),
    )

    def check(self, analysis: Analysis, options: Options) -> Iterator[Finding]:
        doc = analysis.doc
        for job in analysis.jobs:
            secrets = as_text(job.node.get("secrets"))
            ref = parse_uses(job.uses)
            if secrets and secrets.strip().lower() == "inherit" and ref is not None and ref.kind == "remote":
                yield self.finding(
                    doc, job.position("secrets"), Severity.MEDIUM,
                    f"Job `{job.id}` passes every secret to `{ref.name}` with `secrets: inherit`; whoever controls "
                    "that repository gets them all.",
                )

        for parent, key, value, _path in walk_strings(doc.data):
            seen: Counter[str] = Counter()
            for raw, inner in expressions_in(key, value):
                occurrence = seen[raw]
                seen[raw] += 1
                node = try_parse(inner)
                if node is None:
                    continue
                for part in walk(node):
                    if isinstance(part, Call) and part.name == "tojson" and \
                            any(context_path(arg) == ("secrets",) for arg in part.args):
                        yield self.finding(
                            doc, locate_in(doc, parent, key, raw, occurrence), Severity.HIGH,
                            "`toJSON(secrets)` puts every secret available to this workflow into one value; "
                            "a single leak exposes all of them.",
                        )
                    elif isinstance(part, Index) and context_path(part.obj) == ("secrets",) and \
                            not isinstance(part.index, Literal):
                        yield self.finding(
                            doc, locate_in(doc, parent, key, raw, occurrence), Severity.MEDIUM,
                            "Secrets are looked up by a computed name, so the workflow loads every secret it can "
                            "access and readers can't tell which ones it uses.",
                        )
