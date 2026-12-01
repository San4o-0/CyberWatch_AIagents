import uuid
from datetime import datetime

from pydantic import BaseModel

from app.enums import CheckKind, RiskLevel
from app.schemas.chat import Report


class CheckSummary(BaseModel):
    id: uuid.UUID
    kind: CheckKind
    target_display: str
    risk_level: RiskLevel
    sources: list[str]
    created_at: datetime


class CheckDetail(CheckSummary):
    report: Report
