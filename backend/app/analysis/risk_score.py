from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from app.enums import RiskLevel


class Impact(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


_IMPACT_RANK = {Impact.LOW: 1, Impact.MEDIUM: 2, Impact.HIGH: 3}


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


def _deduplicate_signals(signals: list[RiskSignal]) -> list[RiskSignal]:
    by_id: dict[str, RiskSignal] = {}
    order: list[str] = []
    for signal in signals:
        existing = by_id.get(signal.signal_id)
        if existing is None:
            by_id[signal.signal_id] = signal
            order.append(signal.signal_id)
            continue
        if _IMPACT_RANK[signal.impact] > _IMPACT_RANK[existing.impact]:
            by_id[signal.signal_id] = signal
    return [by_id[signal_id] for signal_id in order]


def _unique(values: list[str]) -> list[str]:
    return list(dict.fromkeys(value for value in values if value))


def risk_score(
    signals: list[RiskSignal],
    sources_answered: list[str],
    sources_failed: list[str],
) -> RiskResult:
    unique_signals = _deduplicate_signals(signals)
    answered = _unique(sources_answered)
    failed = _unique(sources_failed)

    highs = [signal for signal in unique_signals if signal.impact is Impact.HIGH]
    mediums = [signal for signal in unique_signals if signal.impact is Impact.MEDIUM]

    if highs or len(mediums) >= 2:
        level = RiskLevel.HIGH
    elif len(mediums) == 1:
        level = RiskLevel.MEDIUM
    elif not answered:
        level = RiskLevel.UNKNOWN
    else:
        level = RiskLevel.LOW

    return RiskResult(
        level=level,
        signals=unique_signals,
        sources_answered=answered,
        sources_failed=failed,
    )
