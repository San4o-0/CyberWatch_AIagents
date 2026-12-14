from enum import StrEnum


class CheckKind(StrEnum):
    URL = "url"
    DOMAIN = "domain"
    EMAIL = "email"
    MESSAGE = "message"
    FILE = "file"
    USERNAME = "username"


class UserRole(StrEnum):
    USER = "user"
    LAB_OPERATOR = "lab_operator"


class RiskLevel(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    UNKNOWN = "unknown"


class RunStatus(StrEnum):
    RUNNING = "running"
    COMPLETED = "completed"
    AWAITING_CONSENT = "awaiting_consent"
    PARTIAL = "partial"
    BUDGET_EXCEEDED = "budget_exceeded"
    REFUSED = "refused"
    FAILED = "failed"


class ActionState(StrEnum):
    PENDING = "pending"
    CONFIRMED = "confirmed"
    POLLING = "polling"
    CANCELLED = "cancelled"
    EXPIRED = "expired"
    DONE = "done"


class Intent(StrEnum):
    URL = "url"
    DOMAIN = "domain"
    EMAIL = "email"
    MESSAGE = "message"
    USERNAME = "username"
    ADVICE = "advice"
    HISTORY = "history"
    SMALL_TALK = "small_talk"
    FOLLOW_UP = "follow_up"
    LAB_REPORT = "lab_report"
    AUDIT = "audit"
    LAB_SCAN = "lab_scan"
