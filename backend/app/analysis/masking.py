from __future__ import annotations

import hashlib
import hmac
import re

from app.config import settings

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_TEXT_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+\-])"
    r"([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})"
    r"(?![A-Za-z0-9.\-])"
)


def mask_email(email: str) -> str:
    value = email.strip()
    if not _EMAIL_RE.match(value):
        return "***"
    local, _, domain = value.rpartition("@")
    if not local:
        return f"***@{domain.lower()}"
    return f"{local[0]}***@{domain.lower()}"


def mask_emails_in_text(text: str) -> str:
    """Mask every email address before storing chat text or sending it as history."""
    return _TEXT_EMAIL_RE.sub(lambda match: mask_email(match.group(1)), text)


def hash_target(value: str, salt: str | None = None) -> str:
    key = (salt if salt is not None else settings.secret_key).encode("utf-8")
    normalized = value.strip().casefold().encode("utf-8")
    return hmac.new(key, normalized, hashlib.sha256).hexdigest()
