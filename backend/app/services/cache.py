from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.db.models import ServiceCache

MAX_KEY_LENGTH = 512


def cache_key(service: str, normalized_target: str) -> str:
    target = normalized_target.strip().casefold()
    key = f"{service}:{target}"
    if len(key) > MAX_KEY_LENGTH:
        digest = hashlib.sha256(target.encode("utf-8")).hexdigest()
        key = f"{service}:sha256:{digest}"
    return key


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


async def get_cached(session: AsyncSession, key: str) -> dict[str, Any] | None:
    record = await session.get(ServiceCache, key)
    if record is None:
        return None
    age = datetime.now(UTC) - _as_utc(record.fetched_at)
    if age > timedelta(hours=settings.service_cache_ttl_hours):
        return None
    return record.response


async def put_cached(session: AsyncSession, key: str, response: dict[str, Any]) -> None:
    record = await session.get(ServiceCache, key)
    now = datetime.now(UTC)
    if record is None:
        session.add(ServiceCache(key=key, response=response, fetched_at=now))
    else:
        record.response = response
        record.fetched_at = now
    await session.flush()
