import uuid

from pydantic import BaseModel, Field

from app.enums import RunStatus
from app.schemas.chat import Report


class UsernameCheckRequest(BaseModel):
    username: str = Field(min_length=2, max_length=64)


class UsernameCheckResponse(BaseModel):
    check_id: uuid.UUID
    status: RunStatus
    target_display: str
    report: Report
    warnings: list[str] = Field(default_factory=list)
    trace_id: str
