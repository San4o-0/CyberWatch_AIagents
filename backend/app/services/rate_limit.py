from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.db.models import AgentRun, Check, EngagementRun, LabScan, SiteAudit
from app.enums import CheckKind


async def check_user_quota(session: AsyncSession, user_id: uuid.UUID) -> bool:
    cutoff = datetime.now(UTC) - timedelta(hours=1)
    count = await session.scalar(
        select(func.count())
        .select_from(AgentRun)
        .where(AgentRun.user_id == user_id, AgentRun.started_at >= cutoff)
    )
    return int(count or 0) < settings.user_rate_limit_per_hour


async def check_audit_quota(session: AsyncSession, user_id: uuid.UUID) -> bool:
    cutoff = datetime.now(UTC) - timedelta(hours=1)
    count = await session.scalar(
        select(func.count())
        .select_from(SiteAudit)
        .where(SiteAudit.user_id == user_id, SiteAudit.created_at >= cutoff)
    )
    return int(count or 0) < settings.user_rate_limit_per_hour


async def check_lab_quota(session: AsyncSession, user_id: uuid.UUID) -> bool:
    cutoff = datetime.now(UTC) - timedelta(hours=1)
    count = await session.scalar(
        select(func.count())
        .select_from(LabScan)
        .where(LabScan.user_id == user_id, LabScan.created_at >= cutoff)
    )
    return int(count or 0) < settings.lab_rate_limit_per_hour


async def check_engagement_quota(session: AsyncSession, user_id: uuid.UUID) -> bool:
    cutoff = datetime.now(UTC) - timedelta(hours=1)
    count = await session.scalar(
        select(func.count())
        .select_from(EngagementRun)
        .where(EngagementRun.user_id == user_id, EngagementRun.created_at >= cutoff)
    )
    return int(count or 0) < settings.engagement_rate_limit_per_hour


async def check_email_quota(session: AsyncSession, user_id: uuid.UUID) -> bool:
    cutoff = datetime.now(UTC) - timedelta(hours=1)
    count = await session.scalar(
        select(func.count())
        .select_from(Check)
        .where(
            Check.user_id == user_id,
            Check.kind == CheckKind.EMAIL.value,
            Check.created_at >= cutoff,
        )
    )
    return int(count or 0) < settings.user_rate_limit_per_hour


async def check_username_quota(session: AsyncSession, user_id: uuid.UUID) -> bool:
    cutoff = datetime.now(UTC) - timedelta(hours=1)
    count = await session.scalar(
        select(func.count())
        .select_from(Check)
        .where(
            Check.user_id == user_id,
            Check.kind == CheckKind.USERNAME.value,
            Check.created_at >= cutoff,
        )
    )
    return int(count or 0) < settings.username_rate_limit_per_hour


async def check_file_quota(session: AsyncSession, user_id: uuid.UUID) -> bool:
    cutoff = datetime.now(UTC) - timedelta(hours=1)
    count = await session.scalar(
        select(func.count())
        .select_from(Check)
        .where(
            Check.user_id == user_id,
            Check.kind == CheckKind.FILE.value,
            Check.created_at >= cutoff,
        )
    )
    return int(count or 0) < settings.user_rate_limit_per_hour
