from __future__ import annotations

import hashlib
import hmac
import re

from app.config import settings

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def mask_email(email: str) -> str:
    value = email.strip()
    if not _EMAIL_RE.match(value):
        return "***"
    local, _, domain = value.rpartition("@")
    if not local:
        return f"***@{domain.lower()}"
    return f"{local[0]}***@{domain.lower()}"


def hash_target(value: str, salt: str | None = None) -> str:
    key = (salt if salt is not None else settings.secret_key).encode("utf-8")
    normalized = value.strip().casefold().encode("utf-8")
    return hmac.new(key, normalized, hashlib.sha256).hexdigest()
