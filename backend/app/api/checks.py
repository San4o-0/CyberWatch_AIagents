import uuid
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import select

from app.api.deps import CurrentUser, DbSession
from app.db.models import Check
from app.enums import CheckKind, RiskLevel
from app.schemas.chat import Report
from app.schemas.checks import CheckDetail, CheckSummary

router = APIRouter(prefix="/checks", tags=["checks"])


def _summary(check: Check) -> CheckSummary:
    return CheckSummary(
        id=check.id,
        kind=CheckKind(check.kind),
        target_display=check.target_display,
        risk_level=RiskLevel(check.risk_level),
        sources=check.sources or [],
        created_at=check.created_at,
    )


@router.get("")
async def list_checks(
    user: CurrentUser,
    session: DbSession,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[CheckSummary]:
    result = await session.scalars(
        select(Check)
        .where(Check.user_id == user.id)
        .order_by(Check.created_at.desc())
        .limit(limit)
        .offset(offset)
    )
    return [_summary(check) for check in result]


@router.get("/{check_id}")
async def get_check(check_id: uuid.UUID, user: CurrentUser, session: DbSession) -> CheckDetail:
    check = await session.get(Check, check_id)
    if check is None or check.user_id != user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Перевірку не знайдено")
    if check.report is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Повний звіт для цієї перевірки недоступний",
        )
    summary = _summary(check)
    return CheckDetail(**summary.model_dump(), report=Report.model_validate(check.report))


@router.delete("/{check_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_check(check_id: uuid.UUID, user: CurrentUser, session: DbSession) -> None:
    check = await session.get(Check, check_id)
    if check is None or check.user_id != user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Перевірку не знайдено")
    await session.delete(check)
    await session.commit()
