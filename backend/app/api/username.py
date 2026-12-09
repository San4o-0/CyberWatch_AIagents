from __future__ import annotations

import uuid

from fastapi import APIRouter, HTTPException, status

from app.agent.collection import InvalidTargetError, ToolCaller, collect_username
from app.agent.explanation import template_report
from app.analysis.risk_score import risk_score
from app.api.deps import CurrentUser, DbSession
from app.db.models import Check
from app.enums import CheckKind
from app.mcp_client.client import mcp_hub
from app.observability.logging import trace_id_var
from app.schemas.username import UsernameCheckRequest, UsernameCheckResponse
from app.services.rate_limit import check_username_quota

router = APIRouter(prefix="/username", tags=["username"])


@router.post("/check")
async def check_username(
    payload: UsernameCheckRequest,
    user: CurrentUser,
    session: DbSession,
) -> UsernameCheckResponse:
    if not await check_username_quota(session, user.id):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Перевищено ліміт перевірок нікнеймів на годину.",
            headers={"Retry-After": "3600"},
        )

    caller = ToolCaller(mcp_hub, session)
    try:
        collected = await collect_username(payload.username, caller)
    except InvalidTargetError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc

    risk = risk_score(
        collected.signals,
        collected.sources_answered,
        collected.sources_failed,
    )
    report = template_report(risk, kind=CheckKind.USERNAME, warnings=collected.warnings)

    check = Check(
        user_id=user.id,
        kind=collected.kind.value,
        target_display=collected.target_display,
        target_hash=collected.target_hash,
        risk_level=risk.level.value,
        report=report.model_dump(mode="json"),
        sources=report.sources,
    )
    session.add(check)
    await session.commit()
    await session.refresh(check)

    trace_id = trace_id_var.get()
    if not trace_id or trace_id == "-":
        trace_id = uuid.uuid4().hex
    return UsernameCheckResponse(
        check_id=check.id,
        status=collected.status,
        target_display=collected.target_display,
        report=report,
        warnings=collected.warnings,
        trace_id=trace_id,
    )
