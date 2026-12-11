from __future__ import annotations

from enum import StrEnum


class ToolErrorCode(StrEnum):
    RATE_LIMITED = "rate_limited"
    UNAVAILABLE = "unavailable"
    TIMEOUT = "timeout"
    NOT_FOUND = "not_found"
    INVALID_INPUT = "invalid_input"
    # The service has no API key in mcp.env: a setup gap, not an outage.
    NOT_CONFIGURED = "not_configured"


class ToolError(Exception):
    def __init__(
        self,
        code: ToolErrorCode,
        message: str = "",
        *,
        retry_after: int | None = None,
        status_code: int | None = None,
    ) -> None:
        super().__init__(message or code.value)
        self.code = code
        self.retry_after = retry_after
        self.status_code = status_code


def error_payload(
    code: ToolErrorCode,
    message: str,
    *,
    retry_after: int | None = None,
) -> dict[str, object]:
    error: dict[str, object] = {"code": code.value, "message": message}
    if retry_after is not None:
        error["retry_after"] = retry_after
    return {"error": error}
