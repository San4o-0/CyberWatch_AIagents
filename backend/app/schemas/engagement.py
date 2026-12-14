from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.engagement.report import EngagementReport
from app.enums import RiskLevel, RunStatus


class EngagementRequest(BaseModel):
    roe: dict[str, Any]
    url: str = Field(min_length=1, max_length=2048)
    confirmed: bool = False


class EngagementResponse(BaseModel):
    run_id: uuid.UUID | None = None
    status: RunStatus
    target_display: str
    report: EngagementReport | None = None
    warnings: list[str] = Field(default_factory=list)
    trace_id: str


class EngagementSummary(BaseModel):
    id: uuid.UUID
    engagement_id: str
    target_display: str
    mode: str
    risk_level: RiskLevel
    status: RunStatus
    ledger_head: str
    created_at: datetime


class EngagementDetail(EngagementSummary):
    report: EngagementReport


class EngagementChatMessage(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(min_length=1, max_length=4000)


class EngagementChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=4000)
    report: dict[str, Any] | None = None
    history: list[EngagementChatMessage] = Field(default_factory=list, max_length=12)
    context_key: str | None = Field(default=None, max_length=128, pattern=r"^[A-Za-z0-9:_-]+$")


class EngagementChatResponse(BaseModel):
    reply: str
    source: Literal["model", "template"]
    trace_id: str
    context_key: str | None = None


class EngagementChatHistory(BaseModel):
    context_key: str | None = None
    messages: list[EngagementChatMessage] = Field(default_factory=list)
