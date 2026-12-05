"""An optional security score, derived only from findings so that every lost point traces back to one.

The rules are deliberately simple and printed with the score:

* Each finding costs `weight[severity] x confidence factor` points from 100.
* Repeats of one rule cost less each time: its n-th most costly finding costs 1/n of its points, because one fix
  pattern usually covers them all. One rule costs at most `RULE_CAP` points, so a pattern repeated many times
  doesn't hide everything else.
* Any critical finding caps the grade at D, however few points it cost: one way for an outsider to take over a
  workflow is enough to fail an audit.

The score is a summary for tracking progress over time, not a measure of how secure a repository is: it only
counts what actaudit can detect.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from .models import Confidence, Finding, Severity

DEFAULT_WEIGHTS: Mapping[Severity, float] = {
    Severity.CRITICAL: 25, Severity.HIGH: 10, Severity.MEDIUM: 4, Severity.LOW: 1, Severity.INFO: 0,
}
CONFIDENCE_FACTOR: Mapping[Confidence, float] = {Confidence.HIGH: 1.0, Confidence.MEDIUM: 0.75, Confidence.LOW: 0.5}
RULE_CAP = 40.0
GRADES = ((90, "A"), (80, "B"), (70, "C"), (60, "D"), (0, "F"))


@dataclass
class ScoreLine:
    rule_id: str
    rule_name: str
    findings: int
    points: float  # after the cap
    uncapped: float

    @property
    def capped(self) -> bool:
        return self.uncapped > self.points


@dataclass
class Score:
    value: int
    grade: str
    lines: list[ScoreLine] = field(default_factory=list)
    weights: Mapping[Severity, float] = field(default_factory=lambda: dict(DEFAULT_WEIGHTS))
    capped_by_critical: bool = False

    def explain(self) -> list[str]:
        weights = ", ".join(f"{s.label} {self.weights[s]:g}" for s in sorted(self.weights, reverse=True))
        factors = ", ".join(f"{c.label} x{f:g}" for c, f in sorted(CONFIDENCE_FACTOR.items(), reverse=True))
        out = [
            "Starts at 100. Each finding costs its severity weight times a confidence factor.",
            f"Weights: {weights}. Confidence: {factors}.",
            "Repeats of a rule cost less: its 2nd finding costs 1/2, its 3rd 1/3, and so on.",
            f"One rule costs at most {RULE_CAP:g} points.",
            "Any critical finding caps the grade at D.",
            "Grades: " + ", ".join(f"{g} >= {lo}" for lo, g in GRADES if lo) + ", F below.",
        ]
        if self.capped_by_critical:
            out.append("This grade was capped at D by a critical finding.")
        return out

    def to_json(self) -> dict:
        return {
            "value": self.value,
            "grade": self.grade,
            "weights": {s.label: w for s, w in sorted(self.weights.items(), reverse=True)},
            "confidence_factors": {c.label: f for c, f in sorted(CONFIDENCE_FACTOR.items(), reverse=True)},
            "rule_cap": RULE_CAP,
            "capped_by_critical": self.capped_by_critical,
            "deductions": [
                {"rule_id": line.rule_id, "rule_name": line.rule_name, "findings": line.findings,
                 "points": round(line.points, 2), **({"uncapped": round(line.uncapped, 2)} if line.capped else {})}
                for line in self.lines
            ],
        }


def parse_weights(text: str) -> dict[Severity, float]:
    """`critical=30,high=10` -> weights, starting from the defaults. Raises ValueError on bad input."""
    weights = dict(DEFAULT_WEIGHTS)
    for item in filter(None, (part.strip() for part in text.split(","))):
        name, sep, value = item.partition("=")
        if not sep:
            raise ValueError(f"expected LEVEL=POINTS, got {item!r}")
        try:
            points = float(value)
        except ValueError:
            raise ValueError(f"{value.strip()!r} is not a number") from None
        if not 0 <= points <= 100:
            raise ValueError(f"points must be between 0 and 100, got {points:g}")
        weights[Severity.parse(name.strip())] = points
    return weights


def format_points(points: float) -> str:
    """10.0 -> "10", 11.7159 -> "11.7"."""
    return f"{points:.1f}".removesuffix(".0")


def grade_for(value: float) -> str:
    return next(grade for low, grade in GRADES if value >= low)


def compute_score(findings: Iterable[Finding], weights: Mapping[Severity, float] | None = None) -> Score:
    weights = dict(weights or DEFAULT_WEIGHTS)
    per_rule: dict[tuple[str, str], list[float]] = defaultdict(list)
    critical = False
    for finding in findings:
        critical |= finding.severity is Severity.CRITICAL
        per_rule[(finding.rule_id, finding.rule_name)].append(
            weights.get(finding.severity, 0) * CONFIDENCE_FACTOR[finding.confidence])
    lines = []
    for (rule_id, name), costs in per_rule.items():
        total = sum(cost / rank for rank, cost in enumerate(sorted(costs, reverse=True), 1))
        lines.append(ScoreLine(rule_id, name, len(costs), min(total, RULE_CAP), total))
    lines = [line for line in lines if line.uncapped > 0]
    lines.sort(key=lambda line: (-line.points, line.rule_id))
    value = max(0, round(100 - sum(line.points for line in lines)))
    grade = grade_for(value)
    capped = critical and grade < "D"  # "A" < "D" alphabetically: any grade better than D
    if capped:
        grade = "D"
    return Score(value, grade, lines, weights, capped)
