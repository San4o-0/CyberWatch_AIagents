from typing import Any

from app.analysis.risk_score import RiskSignal
from app.schemas.chat import Report


def validate_explanation(raw: dict[str, Any], signals: list[RiskSignal]) -> Report | None:
    raise NotImplementedError


def template_report(signals: list[RiskSignal]) -> Report:
    raise NotImplementedError
