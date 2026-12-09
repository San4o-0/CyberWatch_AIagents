import uuid

from pydantic import BaseModel, ConfigDict, Field

from app.enums import RunStatus
from app.schemas.chat import Report


class FileCheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sha256: str = Field(pattern=r"^[0-9a-fA-F]{64}$")
    file_name: str = Field(min_length=1, max_length=255)
    size: int = Field(ge=0)
    magic: str = Field(default="", max_length=64, pattern=r"^[0-9a-fA-F]*$")


class FileCheckResponse(BaseModel):
    check_id: uuid.UUID
    status: RunStatus
    target_display: str
    sha256: str
    report: Report
    warnings: list[str] = Field(default_factory=list)
    trace_id: str
