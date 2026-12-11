from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import select

from app.api.deps import CurrentUser, DbSession
from app.audit.runner import AuditRefusedError, AuditRunner
from app.db.models import SiteAudit
from app.enums import RiskLevel, RunStatus
from app.mcp_client.client import mcp_hub
from app.observability.logging import trace_id_var
from app.schemas.audit import AuditDetail, AuditReport, AuditRequest, AuditResponse, AuditSummary
from app.services.rate_limit import check_audit_quota

router = APIRouter(tags=["audit"])


@router.get("/audit/options")
async def audit_options(user: CurrentUser) -> dict[str, bool]:
    """Whether a new URLScan scan can be offered: URLScan needs an API key for submissions."""
    result = await mcp_hub.call("urlscan_configured", {})
    configured = result.ok and isinstance(result.data, dict) and result.data.get("configured")
    return {"urlscan": bool(configured)}


def _summary(audit: SiteAudit) -> AuditSummary:
    return AuditSummary(
        id=audit.id,
        target_display=audit.target_display,
        risk_level=RiskLevel(audit.risk_level),
        status=RunStatus(audit.status),
        sources=audit.sources or [],
        created_at=audit.created_at,
    )


@router.post("/audit")
async def run_audit(
    payload: AuditRequest,
    user: CurrentUser,
    session: DbSession,
) -> AuditResponse:
    if not await check_audit_quota(session, user.id):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Перевищено ліміт аудитів на годину.",
            headers={"Retry-After": "3600"},
        )
    try:
        return await AuditRunner().run(
            session,
            user.id,
            payload.url,
            allow_urlscan=payload.allow_urlscan,
        )
    except AuditRefusedError as exc:
        trace_id = trace_id_var.get()
        if not trace_id or trace_id == "-":
            trace_id = uuid.uuid4().hex
        return AuditResponse(
            audit_id=None,
            status=RunStatus.REFUSED,
            target_display=payload.url,
            report=None,
            warnings=[str(exc)],
            trace_id=trace_id,
        )


@router.get("/audits")
async def list_audits(
    user: CurrentUser,
    session: DbSession,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[AuditSummary]:
    rows = await session.scalars(
        select(SiteAudit)
        .where(SiteAudit.user_id == user.id)
        .order_by(SiteAudit.created_at.desc())
        .limit(limit)
        .offset(offset)
    )
    return [_summary(item) for item in rows]


@router.get("/audits/{audit_id}")
async def get_audit(
    audit_id: uuid.UUID,
    user: CurrentUser,
    session: DbSession,
) -> AuditDetail:
    audit = await session.get(SiteAudit, audit_id)
    if audit is None or audit.user_id != user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Аудит не знайдено")
    summary = _summary(audit)
    return AuditDetail(
        **summary.model_dump(),
        report=AuditReport.model_validate(audit.report),
    )


@router.delete("/audits/{audit_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_audit(
    audit_id: uuid.UUID,
    user: CurrentUser,
    session: DbSession,
) -> None:
    audit = await session.get(SiteAudit, audit_id)
    if audit is None or audit.user_id != user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Аудит не знайдено")
    await session.delete(audit)
    await session.commit()
