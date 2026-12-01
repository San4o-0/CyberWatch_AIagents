from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import AgentRun, ServiceCache, User
from app.services.auth import hash_password
from app.services.cache import cache_key, get_cached, put_cached
from app.services.rate_limit import check_user_quota


async def test_cache_roundtrip(db_session: AsyncSession) -> None:
    key = cache_key("virustotal", "https://example.com")
    assert await get_cached(db_session, key) is None
    await put_cached(db_session, key, {"found": True})
    assert await get_cached(db_session, key) == {"found": True}
    await put_cached(db_session, key, {"found": False})
    assert await get_cached(db_session, key) == {"found": False}


async def test_cache_expires(db_session: AsyncSession) -> None:
    key = cache_key("rdap", "example.com")
    await put_cached(db_session, key, {"found": True})
    record = await db_session.get(ServiceCache, key)
    assert record is not None
    record.fetched_at = datetime.now(UTC) - timedelta(hours=25)
    await db_session.flush()
    assert await get_cached(db_session, key) is None


def test_cache_key_is_bounded() -> None:
    key = cache_key("service", "a" * 1000)
    assert len(key) <= 512
    assert key.startswith("service:sha256:")
    assert key == cache_key("service", "a" * 1000)


async def test_rate_limit(db_session: AsyncSession) -> None:
    user = User(email="quota@example.com", password_hash=hash_password("StrongPass123!"))
    db_session.add(user)
    await db_session.flush()

    assert await check_user_quota(db_session, user.id) is True
    for index in range(19):
        db_session.add(
            AgentRun(
                user_id=user.id,
                status="completed",
                trace_id=f"trace-{index}",
            )
        )
    await db_session.flush()
    assert await check_user_quota(db_session, user.id) is True

    db_session.add(
        AgentRun(
            user_id=user.id,
            status="completed",
            trace_id=f"trace-{uuid.uuid4()}",
        )
    )
    await db_session.flush()
    assert await check_user_quota(db_session, user.id) is False


async def test_rate_limit_ignores_old_runs(db_session: AsyncSession) -> None:
    user = User(email="old@example.com", password_hash=hash_password("StrongPass123!"))
    db_session.add(user)
    await db_session.flush()
    for index in range(20):
        db_session.add(
            AgentRun(
                user_id=user.id,
                status="completed",
                trace_id=f"old-{index}",
                started_at=datetime.now(UTC) - timedelta(hours=2),
            )
        )
    await db_session.flush()
    assert await check_user_quota(db_session, user.id) is True
