"""AA015: scripts downloaded and executed in one go (`curl ... | sh`), with no integrity check."""

from __future__ import annotations

import re
from collections.abc import Iterator

from ..analysis import Analysis
from ..models import Finding, Severity
from ..yamlio import locate
from .base import Options, Rule, RuleInfo

# The download must be a command of its own (start of line, after a separator, or in a substitution), so
# `echo "use curl | sh"` and `grep curl | sh-lint` are not mistaken for one.
_COMMAND_START = r"(?:^|[;&|({`]|\$\(|<\(|\b(?:then|do|else|sudo|exec|time)\s)\s*"
_FETCH = rf"{_COMMAND_START}(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b"
_SHELL = r"(?:sudo\s+(?:-\S+\s+)*)?(?:ba|z|da|k)?sh|python3?|node|perl|ruby|pwsh|iex|Invoke-Expression"
_PIPE_TO_SHELL = re.compile(rf"{_FETCH}[^|;&\n]*\|\s*(?:{_SHELL})(?![\w./-])", re.IGNORECASE)
_PROCESS_SUBST = re.compile(rf"(?:ba|z)?sh\s+(?:-\S+\s+)*{_FETCH}", re.IGNORECASE)
_EVAL_FETCH = re.compile(rf"(?:eval|iex|Invoke-Expression)\s*[\"(]*\s*{_FETCH}", re.IGNORECASE)
_SINGLE_QUOTED = re.compile(r"'[^'\n]*'")  # literal text in sh and PowerShell: never executed
_URL = re.compile(r"\b(https?)://[^\s\"'|;)]+", re.IGNORECASE)


def remote_executions(script: str) -> Iterator[tuple[int, str, str | None]]:
    """(line index, the command, URL scheme or None) for each download that is executed directly."""
    for index, line in enumerate(script.splitlines()):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        code = _SINGLE_QUOTED.sub(lambda m: "'" + " " * (len(m.group(0)) - 2) + "'", stripped)
        if _PIPE_TO_SHELL.search(code) or _PROCESS_SUBST.search(code) or _EVAL_FETCH.search(code):
            url = _URL.search(stripped)
            yield index, stripped, url.group(1).lower() if url else None


class RemoteScriptExecution(Rule):
    info = RuleInfo(
        id="AA015",
        name="remote-script-execution",
        title="Downloaded script executed without verification",
        default_severity=Severity.LOW,
        summary="A `run:` step pipes a downloaded script straight into a shell or interpreter (`curl ... | sh`), "
                "so whoever controls that URL runs code with the job's secrets.",
        hint="Download to a file, verify a pinned checksum, then run it; or use a pinned action instead.",
        description=(
            "`curl -sSL https://example.com/install.sh | bash` runs whatever the server returns at that moment. "
            "Nothing ties it to a reviewed version: if the site, its CDN or the account behind it is compromised, "
            "the next workflow run executes the attacker's script with this job's token and secrets. Over plain "
            "`http://` anyone on the network path can swap it.\n\n"
            "This is a supply-chain weakness rather than a bug an outsider can trigger, so it is rated low, and "
            "high when the script comes over unencrypted HTTP."
        ),
        remediation=(
            "Pin what you download and check it before running it:\n\n"
            "```bash\n"
            "curl -fsSLo install.sh https://example.com/install-1.4.2.sh\n"
            "echo \"<sha256>  install.sh\" | sha256sum --check\n"
            "bash install.sh\n"
            "```\n\n"
            "Or use a maintained setup action pinned to a commit SHA."
        ),
        references=(
            "https://docs.github.com/en/actions/reference/security/secure-use",
        ),
    )

    def check(self, analysis: Analysis, options: Options) -> Iterator[Finding]:
        doc = analysis.doc
        for step in analysis.steps():
            run = step.run
            if not run:
                continue
            start = step.position("run")[0]
            for _index, command, scheme in remote_executions(run):
                where = locate(doc, start, command, 0, run.count("\n") + 3) or step.position("run")
                insecure = scheme == "http"
                yield self.finding(
                    doc, where, Severity.HIGH if insecure else Severity.LOW,
                    ("A script downloaded over plain HTTP is executed directly; anyone on the network path can "
                     "replace it." if insecure else
                     "A downloaded script is executed directly, without a pinned version or checksum, so whoever "
                     "controls that URL decides what runs with this job's secrets."),
                    [f"command: {command[:160]}"],
                )
