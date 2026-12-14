import uuid
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.enums import RunStatus
from app.schemas.chat import Report


class FileCheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sha256: str = Field(pattern=r"^[0-9a-fA-F]{64}$")
    file_name: str = Field(min_length=1, max_length=255)
    size: int = Field(ge=0)
    magic: str = Field(default="", max_length=64, pattern=r"^[0-9a-fA-F]*$")
    # The chat the file was dropped into: the result stays there for follow-up questions.
    conversation_id: uuid.UUID | None = None


class FileCheckResponse(BaseModel):
    check_id: uuid.UUID
    status: RunStatus
    target_display: str
    sha256: str
    report: Report
    warnings: list[str] = Field(default_factory=list)
    trace_id: str


class FileOptions(BaseModel):
    max_upload_mb: int
    virustotal: bool
    triage: bool
    analyzer: bool


class FileJobOut(BaseModel):
    id: uuid.UUID
    reused: bool = False
    status: str
    file_name: str
    sha256: str
    size: int
    report: Report
    warnings: list[str] = Field(default_factory=list)
    static: dict[str, Any]
    virustotal: dict[str, Any]
    triage: dict[str, Any]
    check_id: uuid.UUID | None = None
