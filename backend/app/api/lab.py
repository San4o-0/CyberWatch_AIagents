from __future__ import annotations

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import select

from app.api.deps import CurrentUser, DbSession
from app.config import settings
from app.db.models import LabScan
from app.enums import RiskLevel, RunStatus
from app.lab.runner import LabError, LabRunner
from app.lab.targets import LabDisabledError, LabTargetError, default_targets, validate_target
from app.lab.zap import ZapClient, ZapError
from app.schemas.lab import LabDetail, LabReport, LabRequest, LabResponse, LabSummary
from app.services.rate_limit import check_lab_quota

router = APIRouter(prefix="/lab", tags=["lab"])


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
        "note": (
            "Allowlist вимкнено: ZAP може сканувати будь-який http/https URL. "
            "Запускайте активні скани лише для систем, на які маєте дозвіл."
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
    try:
        return await LabRunner().run(session, user.id, target)
    except LabError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)
        ) from exc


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
