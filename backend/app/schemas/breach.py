import uuid

from pydantic import BaseModel, Field

from app.enums import RunStatus
from app.schemas.chat import Report


class EmailBreachRequest(BaseModel):
    email: str = Field(min_length=3, max_length=320)


class EmailBreachResponse(BaseModel):
    check_id: uuid.UUID
    status: RunStatus
    target_display: str
    report: Report
    warnings: list[str] = Field(default_factory=list)
    trace_id: str
