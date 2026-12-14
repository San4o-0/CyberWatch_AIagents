from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, Field

from app.enums import RiskLevel, RunStatus


class LabRequest(BaseModel):
    target: str = Field(min_length=1, max_length=2048)
    confirmed: bool = False
    # The chat the scan was confirmed in: the result stays there for follow-up questions.
    conversation_id: uuid.UUID | None = None


class LabAlert(BaseModel):
    plugin_id: str | None = None
    name: str
    risk: str
    confidence: str | None = None
    url: str | None = None
    parameter: str | None = None
    description: str | None = None
    solution: str | None = None
    cwe_id: str | None = None
    wasc_id: str | None = None
    # Alerts of one rule are grouped: how many ZAP raised and a few example URLs.
    count: int = 1
    urls: list[str] = Field(default_factory=list)


class LabReport(BaseModel):
    target: str
    risk_level: RiskLevel
    summary: str
    alerts: list[LabAlert] = Field(default_factory=list)
    counts: dict[str, int] = Field(default_factory=dict)
    total_alerts: int | None = None
    explanation: str | None = None
    explanation_by: str | None = None
    limitations: str
    sources: list[str] = Field(default_factory=lambda: ["ZAP"])


class LabResponse(BaseModel):
    scan_id: uuid.UUID | None = None
    status: RunStatus
    target_display: str
    report: LabReport | None = None
    warnings: list[str] = Field(default_factory=list)
    trace_id: str


class LabSummary(BaseModel):
    id: uuid.UUID
    target_display: str
    risk_level: RiskLevel
    status: RunStatus
    created_at: datetime


class LabDetail(LabSummary):
    report: LabReport
