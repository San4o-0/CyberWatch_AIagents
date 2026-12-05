from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit

from app.config import settings


class LabDisabledError(ValueError):
    pass


class LabTargetError(ValueError):
    pass


def _origin(value: str) -> str:
    raw = value.strip()
    if not raw:
        raise LabTargetError("Порожній target")
    try:
        parts = urlsplit(raw)
    except ValueError as exc:
        raise LabTargetError("Некоректний URL") from exc
    if parts.scheme not in {"http", "https"}:
        raise LabTargetError("Lab приймає лише http/https")
    host = (parts.hostname or "").lower()
    if not host:
        raise LabTargetError("URL без хоста")
    port = parts.port
    if port is None:
        port = 443 if parts.scheme == "https" else 80
    return f"{parts.scheme}://{host}:{port}"


def allowed_targets() -> list[str]:
    return [item.strip() for item in settings.lab_targets.split(",") if item.strip()]


def validate_target(value: str) -> str:
    if not settings.lab_mode:
        raise LabDisabledError("Lab-режим вимкнений")
    origin = _origin(value)
    allowed = {_origin(item) for item in allowed_targets()}
    if origin not in allowed:
        raise LabTargetError(
            "Ціль не входить у lab allowlist. Публічні сайти та довільні URL заборонені."
        )
    parts = urlsplit(value.strip())
    path = parts.path or "/"
    return urlunsplit((parts.scheme, parts.netloc, path, parts.query, ""))
