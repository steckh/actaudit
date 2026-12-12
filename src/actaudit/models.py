"""Core data types shared by the analyzer, the rules and the reporters."""

from __future__ import annotations

import enum
import hashlib
from dataclasses import dataclass, field


class Severity(enum.IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()

    def lowered(self, steps: int = 1) -> Severity:
        return Severity(max(int(Severity.INFO), int(self) - steps))

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError:
            choices = ", ".join(s.label for s in cls)
            raise ValueError(f"unknown severity {value!r} (choose from {choices})") from None


class Confidence(enum.IntEnum):
    """How sure actaudit is that the finding is real, independent of how bad it would be."""

    LOW = 0  # a pattern that often, but not always, means trouble
    MEDIUM = 1  # part of the reasoning is inferred (shell script text, unknown callers, artifact contents)
    HIGH = 2  # follows directly from the workflow's structure

    @property
    def label(self) -> str:
        return self.name.lower()


class Category(enum.Enum):
    """What kind of claim a finding makes, so theoretical risks aren't presented as exploitable bugs."""

    DATA_FLOW = "data-flow"  # attacker-controlled data provably reaches dangerous code an attacker can trigger
    POTENTIAL_DATA_FLOW = "potential-data-flow"  # a flow that depends on inference, callers or a gate
    CONFIGURATION = "configuration"  # a risky setting that makes other attacks easier or worse
    INFORMATIONAL = "informational"  # worth knowing; not a vulnerability by itself

    @property
    def label(self) -> str:
        return self.value

    @property
    def title(self) -> str:
        return {
            "data-flow": "Dangerous data flow",
            "potential-data-flow": "Potential data flow",
            "configuration": "Risky configuration",
            "informational": "Observation",
        }[self.value]


@dataclass(frozen=True)
class Location:
    path: str
    line: int
    column: int


@dataclass
class Finding:
    rule_id: str
    rule_name: str
    severity: Severity
    location: Location
    message: str
    snippet: str = ""
    details: list[str] = field(default_factory=list)
    hint: str = ""
    confidence: Confidence = Confidence.HIGH
    category: Category = Category.CONFIGURATION
    # the attack path, source first and sink last, as computed by the taint analysis
    flow: list[str] = field(default_factory=list)
    # what an attacker who exploits this gets: token permissions, secrets, cloud credentials
    impact: list[str] = field(default_factory=list)
    confidence_reason: str = ""
    status: str = ""  # with --baseline: "new", "unchanged" or "severity-changed"
    origins: list[str] = field(default_factory=list, repr=False)  # call sites the flow entered, outermost first
    # an outsider who exploits this runs code that can save entries to the default branch's Actions cache
    cache_writer: bool = field(default=False, repr=False)

    @property
    def fingerprint(self) -> str:
        """Stable identity across scans: rule, file, the flagged code and what was flagged (not line numbers or
        the severity reasoning, so a finding keeps its identity when lines move or triggers change)."""
        subject = self.message.split(". ", 1)[0]
        code = " ".join(self.snippet.split())
        material = "\0".join((self.rule_id, self.location.path, code, subject))
        return hashlib.sha256(material.encode("utf-8")).hexdigest()[:24]

    def sort_key(self) -> tuple:
        loc = self.location
        return (loc.path, loc.line, loc.column, -int(self.severity), self.rule_id)
