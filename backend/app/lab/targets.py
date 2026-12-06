from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit

from app.config import settings


class LabDisabledError(ValueError):
    pass


class LabTargetError(ValueError):
    pass


def default_targets() -> list[str]:
    """Suggested lab targets.

    This is no longer an allowlist: validation accepts any http/https URL.
    The values are only used to prefill the UI.
    """
    return [item.strip() for item in settings.lab_targets.split(",") if item.strip()]


def validate_target(value: str) -> str:
    if not settings.lab_mode:
        raise LabDisabledError("Lab-режим вимкнений")
    raw = value.strip()
    if not raw:
        raise LabTargetError("Порожній target")
    try:
        parts = urlsplit(raw)
    except ValueError as exc:
        raise LabTargetError("Некоректний URL") from exc
    if parts.scheme not in {"http", "https"}:
        raise LabTargetError("Lab приймає лише http/https")
    if not (parts.hostname or "").strip():
        raise LabTargetError("URL без хоста")
    try:
        _ = parts.port
    except ValueError as exc:
        raise LabTargetError("Некоректний порт") from exc
    path = parts.path or "/"
    return urlunsplit((parts.scheme, parts.netloc, path, parts.query, ""))
