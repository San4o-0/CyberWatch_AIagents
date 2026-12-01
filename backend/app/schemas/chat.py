import uuid

from pydantic import BaseModel, Field

from app.enums import RiskLevel, RunStatus


class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=8000)
    conversation_id: uuid.UUID | None = None


class Finding(BaseModel):
    signal_id: str
    text: str


class Report(BaseModel):
    risk_level: RiskLevel
    summary: str
    findings: list[Finding] = []
    recommendations: list[str] = []
    limitations: str
    sources: list[str] = []


class PendingActionOut(BaseModel):
    id: uuid.UUID
    tool: str
    target_display: str
    explanation: str


class ChatResponse(BaseModel):
    run_id: uuid.UUID
    status: RunStatus
    reply: str
    report: Report | None = None
    pending_actions: list[PendingActionOut] = []
    trace_id: str
