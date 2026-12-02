from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.db.models import AgentRun, PendingAction
from app.enums import ActionState

EXPLANATIONS: dict[str, str] = {
    "urlscan_submit": (
        "URLScan отримає це посилання і зробить знімок сторінки. Сканування буде "
        "unlisted: його не показують у публічному пошуку, але воно зберігається на "
        "серверах URLScan і доступне за посиланням. Не підтверджуйте, якщо в URL є "
        "приватні дані, токени або посилання на внутрішні системи."
    ),
    "vt_submit_url": (
        "VirusTotal отримає це посилання для нового аналізу. Публічний API VirusTotal "
        "може зробити його видимим для інших користувачів сервісу. Не підтверджуйте, "
        "якщо в URL є приватні дані або токени доступу."
    ),
}


def action_fingerprint(tool: str, args: dict[str, Any]) -> str:
    canonical = json.dumps(args, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(f"{tool}:{canonical}".encode()).hexdigest()


async def propose_action(
    session: AsyncSession,
    run_id: uuid.UUID,
    tool: str,
    args: dict[str, Any],
    *,
    target_display: str,
) -> PendingAction:
    fingerprint = action_fingerprint(tool, args)
    existing = await session.scalar(
        select(PendingAction).where(
            PendingAction.run_id == run_id,
            PendingAction.fingerprint == fingerprint,
        )
    )
    if existing is not None:
        return existing

    action = PendingAction(
        run_id=run_id,
        tool=tool,
        args=args,
        fingerprint=fingerprint,
        target_display=target_display[:2048],
        explanation=EXPLANATIONS.get(tool, "Підтвердити виконання дії?"),
        expires_at=datetime.now(UTC) + timedelta(minutes=settings.pending_action_ttl_minutes),
        state=ActionState.PENDING.value,
    )
    session.add(action)
    await session.flush()
    return action


async def get_action_for_user(
    session: AsyncSession,
    action_id: uuid.UUID,
    user_id: uuid.UUID,
) -> tuple[PendingAction, AgentRun] | None:
    result = await session.execute(
        select(PendingAction, AgentRun)
        .join(AgentRun, PendingAction.run_id == AgentRun.id)
        .where(PendingAction.id == action_id, AgentRun.user_id == user_id)
    )
    row = result.first()
    if row is None:
        return None
    return row[0], row[1]


async def cancel_action(session: AsyncSession, action: PendingAction) -> None:
    if action.state == ActionState.PENDING.value:
        action.state = ActionState.CANCELLED.value
        await session.flush()


def action_is_expired(action: PendingAction) -> bool:
    expires = action.expires_at
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=UTC)
    return expires < datetime.now(UTC)
