"""Core data types shared by the analyzer, the rules and the reporters."""

from __future__ import annotations

import enum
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

    def sort_key(self) -> tuple:
        loc = self.location
        return (loc.path, loc.line, loc.column, -int(self.severity), self.rule_id)
