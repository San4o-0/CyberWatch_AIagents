from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.enums import RiskLevel, RunStatus

CheckStatus = Literal["pass", "warn", "fail", "unknown"]


class AuditRequest(BaseModel):
    url: str = Field(min_length=1, max_length=4096)
    allow_urlscan: bool = False


class AuditCheck(BaseModel):
    id: str
    category: str
    title: str
    status: CheckStatus
    details: str
    source: str


class AuditReport(BaseModel):
    risk_level: RiskLevel
    summary: str
    checks: list[AuditCheck] = Field(default_factory=list)
    privacy: list[str] = Field(default_factory=list)
    potential_inputs: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    limitations: str
    sources: list[str] = Field(default_factory=list)


class AuditResponse(BaseModel):
    audit_id: uuid.UUID | None = None
    status: RunStatus
    target_display: str
    report: AuditReport | None = None
    warnings: list[str] = Field(default_factory=list)
    trace_id: str
    scan_result: dict[str, object] | None = None


class AuditSummary(BaseModel):
    id: uuid.UUID
    target_display: str
    risk_level: RiskLevel
    status: RunStatus
    sources: list[str] = Field(default_factory=list)
    created_at: datetime


class AuditDetail(AuditSummary):
    report: AuditReport
