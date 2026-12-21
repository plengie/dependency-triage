"""Core data models for normalized dependency updates and triage results."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

    @property
    def rank(self) -> int:
        return {RiskLevel.LOW: 0, RiskLevel.MEDIUM: 1, RiskLevel.HIGH: 2}[self]

    @classmethod
    def from_rank(cls, rank: int) -> "RiskLevel":
        clamped = max(0, min(2, rank))
        return [cls.LOW, cls.MEDIUM, cls.HIGH][clamped]

    def max_with(self, other: "RiskLevel") -> "RiskLevel":
        return self if self.rank >= other.rank else other

    def raise_by(self, steps: int) -> "RiskLevel":
        return RiskLevel.from_rank(self.rank + steps)

    def lower_by(self, steps: int) -> "RiskLevel":
        return RiskLevel.from_rank(self.rank - steps)


@dataclass(frozen=True)
class DependencyUpdate:
    """Bot-agnostic representation of a single dependency bump inside a PR."""

    name: str
    from_version: str = ""
    to_version: str = ""
    update_type: str = "unknown"  # patch | minor | major | digest | unknown
    ecosystem: str = ""
    is_dev: bool = False
    is_security: bool = False
    source_bot: str = ""


@dataclass(frozen=True)
class VulnSignal:
    """Optional CISA KEV / EPSS enrichment attached to a CVE referenced by a PR."""

    cve_id: str
    in_kev: bool = False
    kev_ransomware: bool = False
    epss: float | None = None
    epss_percentile: float | None = None


@dataclass
class Reason:
    """Human-readable explanation of why a rule influenced the risk rating."""

    rule: str
    level: RiskLevel
    detail: str


@dataclass
class TriageResult:
    """Final output written as JSON and rendered as the PR comment."""

    level: RiskLevel
    bot: str
    policy_source: str
    updates: list[DependencyUpdate] = field(default_factory=list)
    reasons: list[Reason] = field(default_factory=list)
    vuln_signals: list[VulnSignal] = field(default_factory=list)
    failsafe_reason: str | None = None
    comment: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "level": self.level.value,
            "bot": self.bot,
            "policy_source": self.policy_source,
            "updates": [asdict(u) for u in self.updates],
            "reasons": [
                {"rule": r.rule, "level": r.level.value, "detail": r.detail}
                for r in self.reasons
            ],
            "vuln_signals": [asdict(v) for v in self.vuln_signals],
            "failsafe_reason": self.failsafe_reason,
            "comment": self.comment,
        }
