from __future__ import annotations

import asyncio
import logging
import os
import tempfile
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import APIRouter, HTTPException, Query, status
from pydantic import ValidationError
from sqlalchemy import select

from app.agent.model import model_client, to_plain_text
from app.analysis.masking import hash_target
from app.api.deps import CurrentUser, DbSession
from app.config import settings
from app.db.models import EngagementChatMessage as EngagementChatMessageRow
from app.db.models import EngagementRun
from app.engagement.agent import EngagementAgent
from app.engagement.ledger import AuditLedger
from app.engagement.report import EngagementReport
from app.engagement.roe import DEFAULT_SECRET_ENV, RoeError, RulesOfEngagement
from app.engagement.scope import ScopeError
from app.engagement.tools import BudgetExceeded, GuardedHttp, HttpError, RequestBudget
from app.enums import RiskLevel, RunStatus, UserRole
from app.observability.logging import trace_id_var
from app.schemas.engagement import (
    EngagementChatHistory,
    EngagementChatMessage,
    EngagementChatRequest,
    EngagementChatResponse,
    EngagementDetail,
    EngagementRequest,
    EngagementResponse,
    EngagementSummary,
)
from app.services.rate_limit import check_engagement_quota

router = APIRouter(prefix="/engagement", tags=["engagement"])
logger = logging.getLogger("cyberwatch.engagement")


def _deny(user_id: uuid.UUID, reason: str, target: str) -> None:
    logger.warning(
        "engagement denied",
        extra={
            "extra_fields": {
                "event": "permission_denied",
                "action": "engagement_run",
                "reason": reason,
                "user": hash_target(str(user_id))[:12],
                "target": hash_target(target)[:12],
            }
        },
    )


def _trace_id() -> str:
    trace_id = trace_id_var.get()
    if not trace_id or trace_id == "-":
        return uuid.uuid4().hex
    return trace_id


def _effective_limit(roe: RulesOfEngagement) -> int:
    return max(1, min(roe.limits.max_requests, settings.engagement_max_requests))


def _ledger_path() -> Path:
    base = (
        Path(settings.engagement_ledger_dir)
        if settings.engagement_ledger_dir
        else Path(tempfile.gettempdir()) / "cyberwatch-engagement"
    )
    return base / f"{uuid.uuid4().hex}.jsonl"


def _make_http(roe: RulesOfEngagement, ledger: AuditLedger) -> GuardedHttp:
    budget = RequestBudget(_effective_limit(roe), roe.limits.requests_per_second)
    return GuardedHttp(roe.scope(), budget, ledger)


def _parse_roe(raw: dict[str, Any]) -> RulesOfEngagement:
    try:
        return RulesOfEngagement.model_validate(raw)
    except ValidationError as exc:
        first = exc.errors()[0]
        location = ".".join(str(part) for part in first.get("loc", ())) or "<root>"
        message = (
            "unexpected field"
            if first.get("type") == "extra_forbidden"
            else str(first.get("msg") or "invalid value")
        )
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"invalid rules of engagement at {location}: {message}",
        ) from exc


def _authorize(roe: RulesOfEngagement) -> None:
    """Window, scope and signature checks that must pass before any request."""
    try:
        roe.check_window()
        roe.scope()
    except RoeError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc

    if roe.mode == "lab":
        if settings.environment == "production":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="lab RoE is not accepted in production; use a signed live RoE",
            )
        return

    secret = os.environ.get(DEFAULT_SECRET_ENV)
    if not secret:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                f"live engagements are disabled: {DEFAULT_SECRET_ENV} "
                "is not configured on the server"
            ),
        )
    try:
        roe.verify(secret)
    except RoeError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc


_SEVERITIES = {"high", "medium", "low", "info"}


def _short(value: Any, limit: int = 600) -> str:
    return str(value).strip()[:limit] if value is not None else ""


def _chat_finding(item: Any, index: int) -> dict[str, Any] | None:
    if not isinstance(item, dict):
        return None
    title = _short(item.get("title") or item.get("name"))
    if not title:
        return None
    severity = _short(item.get("severity") or item.get("risk") or "info").lower()
    if severity == "informational":
        severity = "info"
    if severity not in _SEVERITIES:
        severity = "info"
    return {
        "id": _short(item.get("id") or item.get("plugin_id") or f"F-{index + 1:03d}", 80),
        "severity": severity,
        "title": title,
        "fix": _short(item.get("fix") or item.get("solution")),
        "details": _short(item.get("details") or item.get("description")),
    }


def _chat_context(raw: dict[str, Any] | None) -> dict[str, Any]:
    if not raw or not isinstance(raw, dict):
        return {
            "status": "no_report",
            "note": "Ще немає звіту. Запустіть перевірку, щоб отримати конкретні висновки.",
        }

    findings: list[dict[str, Any]] = []
    raw_findings = raw.get("findings")
    if isinstance(raw_findings, list):
        for item in raw_findings[:20]:
            finding = _chat_finding(item, len(findings))
            if finding:
                findings.append(finding)

    # ZAP reports use `alerts` instead of `findings`.
    raw_alerts = raw.get("alerts")
    if not findings and isinstance(raw_alerts, list):
        for item in raw_alerts[:20]:
            finding = _chat_finding(item, len(findings))
            if finding:
                findings.append(finding)

    probes: list[dict[str, Any]] = []
    raw_probes = raw.get("probes")
    if isinstance(raw_probes, list):
        for item in raw_probes[:10]:
            if isinstance(item, dict):
                probes.append(
                    {
                        "path": _short(item.get("path"), 200),
                        "status": item.get("status"),
                        "note": _short(item.get("note"), 300),
                    }
                )

    mode = _short(raw.get("mode"), 32) or ("zap" if raw_alerts else "posture")
    return {
        "status": "report",
        "mode": mode,
        "engagement_id": _short(raw.get("engagement_id"), 128),
        "target": _short(raw.get("target") or raw.get("target_display"), 2048),
        "risk_level": _short(raw.get("risk_level"), 32) or "unknown",
        "requests_used": raw.get("requests_used"),
        "requests_limit": raw.get("requests_limit"),
        "findings": findings,
        "probes": probes,
        "limitations": _short(raw.get("limitations"))
        or "Це автоматичний огляд; він не гарантує відсутності інших вразливостей.",
    }


def _template_reply(context: dict[str, Any]) -> str:
    if context.get("status") != "report":
        return (
            "Спочатку запустіть перевірку сайту. Після цього я зможу пояснити знахідки, "
            "підказати, що виправити першим, і відповісти на питання про ризики."
        )
    findings = context.get("findings") or []
    is_zap = context.get("mode") == "zap"
    if not findings:
        if is_zap:
            return (
                "ZAP не повернув сповіщень. Це не означає, що сайт повністю безпечний: "
                "активний скан автоматичний і неповний, тож варто перевірити авторизацію, "
                "бізнес-логіку та залежності окремо."
            )
        return (
            "У межах цього posture-огляду критичних проблем не виявлено. Це не означає, "
            "що сайт повністю безпечний: перевірка пасивна й не шукає SQL injection, XSS "
            "чи проблеми авторизації. Варто регулярно оновлювати залежності та перевіряти "
            "заголовки й cookies."
        )
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    top = sorted(findings, key=lambda item: order.get(item.get("severity"), 9))[:3]
    lines = ["За останнім оглядом варто почати з:"]
    for item in top:
        lines.append(f"• {item['title']} ({item['severity']}) — {item['fix']}")
    lines.append(
        "Після виправлень запустіть перевірку ще раз. "
        + (
            "Це автоматичний активний скан ZAP; він не замінює повний пентест і не "
            "гарантує відсутності інших вразливостей."
            if is_zap
            else "Це posture-огляд: він не замінює повний пентест і не гарантує "
            "відсутності інших вразливостей."
        )
    )
    return "\n".join(lines)


def _summary(run: EngagementRun) -> EngagementSummary:
    return EngagementSummary(
        id=run.id,
        engagement_id=run.engagement_id,
        target_display=run.target_display,
        mode=run.mode,
        risk_level=RiskLevel(run.risk_level),
        status=RunStatus(run.status),
        ledger_head=run.ledger_head,
        created_at=run.created_at,
    )


@router.get("/status")
async def engagement_status() -> dict[str, Any]:
    return {
        "enabled": settings.engagement_enabled,
        "requires_operator_role": settings.engagement_require_operator_role,
        "allowlist_enforced": True,
        "signature_required_for_live": True,
        "max_requests_ceiling": settings.engagement_max_requests,
        "rate_limit_per_hour": settings.engagement_rate_limit_per_hour,
        "note": (
            "Кожен запуск вимагає RoE (scope, ліміти, фази) і пише кожен крок в audit-ledger. "
            "Це posture-огляд без payload-атак, а не повний пентест."
        ),
    }


@router.post("/run")
async def run_engagement(
    payload: EngagementRequest,
    user: CurrentUser,
    session: DbSession,
) -> EngagementResponse:
    if not settings.engagement_enabled:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Engagement-режим вимкнений"
        )
    if settings.engagement_require_operator_role and user.role != UserRole.LAB_OPERATOR:
        _deny(user.id, "role", payload.url)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Оцінку дозволено лише ролі «оператор лабораторії».",
        )
    if not payload.confirmed:
        _deny(user.id, "not_confirmed", payload.url)
        raise HTTPException(
            status_code=status.HTTP_428_PRECONDITION_REQUIRED,
            detail="Підтвердьте, що маєте письмовий дозвіл власника цілі.",
        )

    roe = _parse_roe(payload.roe)
    if not (roe.allows_phase("recon") or roe.allows_phase("posture")):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="RoE не дозволяє потрібні фази (recon/posture)",
        )
    _authorize(roe)

    try:
        roe.scope().check(payload.url)
    except ScopeError as exc:
        _deny(user.id, "scope", payload.url)
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc

    if not await check_engagement_quota(session, user.id):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Перевищено ліміт engagement-запусків на годину.",
            headers={"Retry-After": "3600"},
        )

    ledger = AuditLedger(_ledger_path())
    http = _make_http(roe, ledger)
    try:
        async with http:
            report: EngagementReport = await EngagementAgent(
                roe, ledger, http, requests_limit=_effective_limit(roe)
            ).run(payload.url)
    except ScopeError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except BudgetExceeded as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=str(exc),
            headers={"Retry-After": "3600"},
        ) from exc
    except HttpError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Ціль не відповіла на запит: {exc}",
        ) from exc

    run = EngagementRun(
        user_id=user.id,
        engagement_id=roe.engagement_id,
        target_display=report.target,
        target_hash=hash_target(report.target),
        mode=roe.mode,
        risk_level=report.risk_level.value,
        status=RunStatus.COMPLETED.value,
        report=report.model_dump(mode="json"),
        ledger_head=report.ledger_head,
    )
    session.add(run)
    await session.commit()
    await session.refresh(run)

    return EngagementResponse(
        run_id=run.id,
        status=RunStatus.COMPLETED,
        target_display=run.target_display,
        report=report,
        trace_id=_trace_id(),
    )


def _chat_context_key(report: dict[str, Any] | None, requested: str | None) -> str:
    if requested:
        return requested
    if isinstance(report, dict):
        engagement_id = _short(report.get("engagement_id"), 80)
        if engagement_id:
            return f"engagement-id:{engagement_id}"
        target = _short(report.get("target") or report.get("target_display"), 200)
        mode = _short(report.get("mode"), 32) or ("zap" if report.get("alerts") else "posture")
        if target:
            return f"{mode}:{hash_target(target)[:32]}"
    return "general"


async def _stored_history(
    session: DbSession, user_id: uuid.UUID, context_key: str, limit: int = 10
) -> list[dict[str, str]]:
    rows = await session.scalars(
        select(EngagementChatMessageRow)
        .where(
            EngagementChatMessageRow.user_id == user_id,
            EngagementChatMessageRow.context_key == context_key,
        )
        .order_by(
            EngagementChatMessageRow.created_at.desc(),
            EngagementChatMessageRow.id.desc(),
        )
        .limit(limit)
    )
    return [{"role": row.role, "content": row.content} for row in reversed(list(rows))]


def _save_turn(
    session: DbSession,
    user_id: uuid.UUID,
    context_key: str,
    question: str,
    reply: str,
) -> None:
    now = datetime.now(UTC)
    session.add_all(
        [
            EngagementChatMessageRow(
                user_id=user_id,
                context_key=context_key,
                role="user",
                content=question,
                created_at=now,
            ),
            EngagementChatMessageRow(
                user_id=user_id,
                context_key=context_key,
                role="assistant",
                content=reply,
                created_at=now + timedelta(microseconds=1),
            ),
        ]
    )


@router.post("/chat")
async def engagement_chat(
    payload: EngagementChatRequest,
    user: CurrentUser,
    session: DbSession,
) -> EngagementChatResponse:
    context = _chat_context(payload.report)
    context_key = _chat_context_key(payload.report, payload.context_key)
    stored = await _stored_history(session, user.id, context_key)
    history = stored or [message.model_dump() for message in payload.history[-10:]]
    turn = None
    session_id = f"engagement-{hash_target(str(user.id))[:16]}"
    try:
        async with asyncio.timeout(20):
            turn = await model_client.engagement_chat(
                payload.message,
                context,
                history,
                session_id=session_id,
            )
    except TimeoutError:
        turn = None
    except Exception as exc:  # noqa: BLE001
        logger.warning("Engagement chat model failed: %s", type(exc).__name__)
        turn = None
    model_reply = to_plain_text(turn.content or "") if turn and turn.content else ""
    if model_reply:
        reply = model_reply
        source: Literal["model", "template"] = "model"
    else:
        reply = _template_reply(context)
        source = "template"
    _save_turn(session, user.id, context_key, payload.message, reply)
    await session.commit()
    return EngagementChatResponse(
        reply=reply,
        source=source,
        trace_id=_trace_id(),
        context_key=context_key,
    )


@router.get("/chat/history")
async def engagement_chat_history(
    user: CurrentUser,
    session: DbSession,
    context_key: Annotated[str | None, Query(max_length=128, pattern=r"^[A-Za-z0-9:_-]+$")] = None,
) -> EngagementChatHistory:
    key = context_key
    if key is None:
        key = await session.scalar(
            select(EngagementChatMessageRow.context_key)
            .where(EngagementChatMessageRow.user_id == user.id)
            .order_by(
                EngagementChatMessageRow.created_at.desc(),
                EngagementChatMessageRow.id.desc(),
            )
            .limit(1)
        )
    if key is None:
        return EngagementChatHistory()
    rows = await session.scalars(
        select(EngagementChatMessageRow)
        .where(
            EngagementChatMessageRow.user_id == user.id,
            EngagementChatMessageRow.context_key == key,
        )
        .order_by(
            EngagementChatMessageRow.created_at.asc(),
            EngagementChatMessageRow.id.asc(),
        )
    )
    return EngagementChatHistory(
        context_key=key,
        messages=[
            EngagementChatMessage(
                role="assistant" if row.role == "assistant" else "user",
                content=row.content,
            )
            for row in rows
        ],
    )


@router.get("/runs")
async def list_engagement_runs(
    user: CurrentUser,
    session: DbSession,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[EngagementSummary]:
    runs = await session.scalars(
        select(EngagementRun)
        .where(EngagementRun.user_id == user.id)
        .order_by(EngagementRun.created_at.desc())
        .limit(limit)
        .offset(offset)
    )
    return [_summary(run) for run in runs]


@router.get("/runs/{run_id}")
async def get_engagement_run(
    run_id: uuid.UUID,
    user: CurrentUser,
    session: DbSession,
) -> EngagementDetail:
    run = await session.get(EngagementRun, run_id)
    if run is None or run.user_id != user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Запуск не знайдено")
    summary = _summary(run)
    return EngagementDetail(
        **summary.model_dump(),
        report=EngagementReport.model_validate(run.report),
    )


@router.delete("/runs/{run_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_engagement_run(
    run_id: uuid.UUID,
    user: CurrentUser,
    session: DbSession,
) -> None:
    run = await session.get(EngagementRun, run_id)
    if run is None or run.user_id != user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Запуск не знайдено")
    await session.delete(run)
    await session.commit()
