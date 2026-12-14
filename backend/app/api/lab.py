from __future__ import annotations

import logging
import uuid
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import select

from app.analysis.masking import hash_target
from app.api.deps import CurrentUser, DbSession
from app.config import settings
from app.db.models import LabScan
from app.enums import RiskLevel, RunStatus, UserRole
from app.lab.runner import LabError, LabRunner
from app.lab.targets import LabDisabledError, LabTargetError, default_targets, validate_target
from app.lab.zap import ZapClient, ZapError
from app.schemas.lab import LabDetail, LabReport, LabRequest, LabResponse, LabSummary
from app.services.conversations import (
    ConversationNotFoundError,
    get_or_create_conversation,
    lab_scan_context,
    record_exchange,
    remember_report,
)
from app.services.rate_limit import check_lab_quota

router = APIRouter(prefix="/lab", tags=["lab"])
logger = logging.getLogger("cyberwatch.lab")

# Active scans currently running in this process, keyed by (user, target).
_running_scans: set[tuple[uuid.UUID, str]] = set()


def _deny(user_id: uuid.UUID, reason: str, target: str) -> None:
    """Leave a masked trace: no e-mail and no raw target, only short hashes."""
    logger.warning(
        "lab scan denied",
        extra={
            "extra_fields": {
                "event": "permission_denied",
                "action": "lab_scan",
                "reason": reason,
                "user": hash_target(str(user_id))[:12],
                "target": hash_target(target)[:12],
            }
        },
    )


def _summary(scan: LabScan) -> LabSummary:
    return LabSummary(
        id=scan.id,
        target_display=scan.target_display,
        risk_level=RiskLevel(scan.risk_level),
        status=RunStatus(scan.status),
        created_at=scan.created_at,
    )


async def _zap_health() -> tuple[bool, str | None]:
    """Ping ZAP so the UI does not claim it is available just because lab mode is on."""
    if not settings.lab_mode:
        return False, None
    try:
        version = await ZapClient(
            settings.zap_api_url,
            settings.zap_api_key,
            timeout_s=2.0,
        ).version()
    except ZapError:
        return False, None
    return True, version or None


@router.get("/status")
async def lab_status() -> dict[str, Any]:
    zap_available, zap_version = await _zap_health()
    return {
        "enabled": settings.lab_mode,
        "zap_available": zap_available,
        "zap_version": zap_version,
        "targets": default_targets() if settings.lab_mode else [],
        "allowlist_enforced": False,
        "requires_operator_role": settings.lab_require_operator_role,
        "note": (
            "Allowlist вимкнено: ZAP може сканувати будь-який http/https URL, зокрема "
            "зовнішні сайти. Домен без схеми отримує https:// автоматично. Запускайте "
            "активні скани лише для систем, на які маєте дозвіл."
        ),
    }


@router.post("/scan")
async def run_lab_scan(
    payload: LabRequest,
    user: CurrentUser,
    session: DbSession,
) -> LabResponse:
    if not settings.lab_mode:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Lab-режим вимкнений")
    if settings.lab_require_operator_role and user.role != UserRole.LAB_OPERATOR:
        _deny(user.id, "role", payload.target)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "Активний скан вразливостей дозволено лише ролі «оператор лабораторії». "
                "Ваш акаунт може переглядати пасивні перевірки, але не атакувати сайти."
            ),
        )
    if not payload.confirmed:
        _deny(user.id, "not_confirmed", payload.target)
        raise HTTPException(
            status_code=status.HTTP_428_PRECONDITION_REQUIRED,
            detail="Підтвердьте, що маєте дозвіл власника системи на активне сканування.",
        )
    try:
        target = validate_target(payload.target)
    except LabDisabledError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except LabTargetError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc

    if not await check_lab_quota(session, user.id):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Перевищено ліміт lab-сканів на годину.",
            headers={"Retry-After": "3600"},
        )
    key = (user.id, target)
    if key in _running_scans:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Скан цієї адреси вже виконується. Дочекайтеся результату.",
        )
    _running_scans.add(key)
    try:
        response = await LabRunner().run(session, user.id, target)
    except LabError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)
        ) from exc
    finally:
        _running_scans.discard(key)
    if payload.conversation_id is not None and response.report is not None:
        await _keep_in_chat(session, user.id, payload.conversation_id, response, response.report)
    return response


async def _keep_in_chat(
    session: DbSession,
    user_id: uuid.UUID,
    conversation_id: uuid.UUID,
    response: LabResponse,
    report: LabReport,
) -> None:
    """A scan confirmed in the chat: its result stays there, so «Що це означає?» refers to it.
    The scan is already saved; a foreign chat id is ignored rather than failing the scan."""
    try:
        conversation = await get_or_create_conversation(
            session, user_id, conversation_id, f"Повне сканування {response.target_display}"
        )
    except ConversationNotFoundError:
        return
    record_exchange(session, conversation, None, report.explanation or report.summary)
    remember_report(
        session,
        conversation.id,
        lab_scan_context(response.target_display, response.status.value, report),
    )
    await session.commit()


@router.get("/scans")
async def list_lab_scans(
    user: CurrentUser,
    session: DbSession,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[LabSummary]:
    if not settings.lab_mode:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Lab-режим вимкнений")
    scans = await session.scalars(
        select(LabScan)
        .where(LabScan.user_id == user.id)
        .order_by(LabScan.created_at.desc())
        .limit(limit)
        .offset(offset)
    )
    return [_summary(scan) for scan in scans]


@router.get("/scans/{scan_id}")
async def get_lab_scan(
    scan_id: uuid.UUID,
    user: CurrentUser,
    session: DbSession,
) -> LabDetail:
    if not settings.lab_mode:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Lab-режим вимкнений")
    scan = await session.get(LabScan, scan_id)
    if scan is None or scan.user_id != user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Lab-скан не знайдено")
    summary = _summary(scan)
    return LabDetail(**summary.model_dump(), report=LabReport.model_validate(scan.report))


@router.delete("/scans/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_lab_scan(
    scan_id: uuid.UUID,
    user: CurrentUser,
    session: DbSession,
) -> None:
    if not settings.lab_mode:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Lab-режим вимкнений")
    scan = await session.get(LabScan, scan_id)
    if scan is None or scan.user_id != user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Lab-скан не знайдено")
    await session.delete(scan)
    await session.commit()
