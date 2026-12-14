import uuid
from datetime import datetime

from pydantic import BaseModel, Field

from app.enums import RiskLevel, RunStatus
from app.schemas.audit import AuditReport


class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=8000)
    conversation_id: uuid.UUID | None = None


class Finding(BaseModel):
    signal_id: str
    text: str
    quote: str | None = None
    source: str | None = None


class BreachItem(BaseModel):
    name: str | None = None
    title: str | None = None
    domain: str | None = None
    breach_date: str | None = None
    added_date: str | None = None
    pwn_count: int | None = None
    data_classes: list[str] = Field(default_factory=list)
    is_verified: bool | None = None
    is_sensitive: bool | None = None
    is_spam_list: bool | None = None
    description: str | None = None
    disclosure_url: str | None = None
    attribution: str | None = None
    is_malware: bool | None = None
    is_fabricated: bool | None = None
    is_retired: bool | None = None
    is_subscription_free: bool | None = None
    industry: str | None = None


class UsernameAccount(BaseModel):
    site: str
    url: str | None = None
    tags: list[str] = Field(default_factory=list)
    rank: int | None = None


class UsernameUnresolved(BaseModel):
    site: str
    status: str | None = None
    rank: int | None = None


class Report(BaseModel):
    risk_level: RiskLevel
    summary: str
    findings: list[Finding] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    limitations: str
    sources: list[str] = Field(default_factory=list)
    sources_failed: list[str] = Field(default_factory=list)
    breaches: list[BreachItem] = Field(default_factory=list)
    breach_count: int | None = None
    breach_source: str | None = None
    accounts: list[UsernameAccount] = Field(default_factory=list)
    account_count: int | None = None
    account_source: str | None = None
    account_checked: int | None = None
    account_answered: int | None = None
    username_unresolved: list[UsernameUnresolved] = Field(default_factory=list)


class PendingActionOut(BaseModel):
    id: uuid.UUID
    tool: str
    target_display: str
    explanation: str
    expires_at: datetime | None = None
    state: str = "pending"


class LabOffer(BaseModel):
    """An active scan asked for in the chat. It starts only after the user confirms it."""

    target: str


class ChatResponse(BaseModel):
    run_id: uuid.UUID
    conversation_id: uuid.UUID
    status: RunStatus
    reply: str
    report: Report | None = None
    pending_actions: list[PendingActionOut] = Field(default_factory=list)
    trace_id: str
    warnings: list[str] = Field(default_factory=list)
    scan_result: dict[str, object] | None = None
    target_display: str | None = None
    # A passive site audit asked for in the chat («аудит https://…»).
    audit_report: AuditReport | None = None
    lab_offer: LabOffer | None = None
