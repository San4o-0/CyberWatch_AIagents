from enum import StrEnum


class ToolErrorCode(StrEnum):
    RATE_LIMITED = "rate_limited"
    UNAVAILABLE = "unavailable"
    TIMEOUT = "timeout"
    NOT_FOUND = "not_found"
    INVALID_INPUT = "invalid_input"


class ToolError(Exception):
    def __init__(self, code: ToolErrorCode, message: str = "") -> None:
        super().__init__(message or code.value)
        self.code = code
