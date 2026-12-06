from __future__ import annotations

import uuid

from fastapi import APIRouter, HTTPException, status

from app.agent.collection import InvalidTargetError, ToolCaller, collect_email
from app.agent.explanation import template_report
from app.analysis.risk_score import risk_score
from app.api.deps import CurrentUser, DbSession
from app.db.models import Check
from app.enums import CheckKind
from app.mcp_client.client import mcp_hub
from app.observability.logging import trace_id_var
from app.schemas.breach import EmailBreachRequest, EmailBreachResponse
from app.services.rate_limit import check_email_quota

router = APIRouter(prefix="/breach", tags=["breach"])


@router.post("/email")
async def check_email_breaches(
    payload: EmailBreachRequest,
    user: CurrentUser,
    session: DbSession,
) -> EmailBreachResponse:
    if not await check_email_quota(session, user.id):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Перевищено ліміт перевірок пошти на годину.",
            headers={"Retry-After": "3600"},
        )

    caller = ToolCaller(mcp_hub, session)
    try:
        collected = await collect_email(payload.email, caller)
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
    report = template_report(risk, kind=CheckKind.EMAIL, warnings=collected.warnings)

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
    return EmailBreachResponse(
        check_id=check.id,
        status=collected.status,
        target_display=collected.target_display,
        report=report,
        warnings=collected.warnings,
        trace_id=trace_id,
    )
