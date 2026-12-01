from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from app.enums import RiskLevel


class Impact(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


@dataclass(frozen=True)
class RiskSignal:
    signal_id: str
    source: str
    impact: Impact
    value: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class RiskResult:
    level: RiskLevel
    signals: list[RiskSignal]
    sources_answered: list[str]
    sources_failed: list[str]


def risk_score(
    signals: list[RiskSignal], sources_answered: list[str], sources_failed: list[str]
) -> RiskResult:
    raise NotImplementedError
