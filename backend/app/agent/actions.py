from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.consent import action_is_expired, get_action_for_user
from app.agent.explanation import template_report
from app.agent.signals import urlscan_result_signals
from app.analysis.risk_score import Impact, RiskSignal, risk_score
from app.config import settings
from app.db.models import AgentRun, Check, PendingAction, Signal
from app.enums import ActionState, CheckKind, RunStatus
from app.mcp_client.client import McpHub, mcp_hub
from app.schemas.chat import ChatResponse, PendingActionOut, Report


class ActionNotFoundError(Exception):
    pass


class ActionStateError(Exception):
    pass


class ActionExpiredError(Exception):
    pass


def _pending_out(action: PendingAction) -> PendingActionOut:
    return PendingActionOut(
        id=action.id,
        tool=action.tool,
        target_display=action.target_display,
        explanation=action.explanation,
        expires_at=action.expires_at,
        state=action.state,
    )


def _report_of(check: Check) -> Report | None:
    if not check.report:
        return None
    try:
        return Report.model_validate(check.report)
    except ValueError:
        return None


async def _remaining_actions(session: AsyncSession, run_id: uuid.UUID) -> list[PendingAction]:
    result = await session.scalars(
        select(PendingAction).where(
            PendingAction.run_id == run_id,
            PendingAction.state.in_([ActionState.PENDING.value, ActionState.POLLING.value]),
        )
    )
    return list(result)


def _response(
    run: AgentRun,
    *,
    status: RunStatus,
    reply: str,
    report: Report | None,
    pending: list[PendingAction],
    warnings: list[str] | None = None,
    scan_result: dict[str, Any] | None = None,
) -> ChatResponse:
    if run.conversation_id is None:
        raise ActionStateError("У запуску немає розмови")
    return ChatResponse(
        run_id=run.id,
        conversation_id=run.conversation_id,
        status=status,
        reply=reply,
        report=report,
        pending_actions=[_pending_out(action) for action in pending],
        trace_id=run.trace_id,
        warnings=warnings or [],
        scan_result=scan_result,
    )


async def _update_report_from_scan(
    session: AsyncSession,
    check: Check,
    scan_data: dict[str, Any],
) -> tuple[Report, list[str]]:
    existing_rows = (await session.scalars(select(Signal).where(Signal.check_id == check.id))).all()
    existing = [
        RiskSignal(
            signal_id=row.signal_id,
            source=row.source,
            impact=Impact(row.impact),
            value=row.value,
        )
        for row in existing_rows
    ]
    new_signals = urlscan_result_signals(scan_data)
    merged = [*existing, *new_signals]
    sources = list(dict.fromkeys([*(check.sources or []), "URLScan"]))
    result = risk_score(merged, sources, [])
    warnings: list[str] = []
    if not scan_data.get("ready"):
        warnings.append("URLScan ще не повернув результат")
    report = template_report(result, kind=CheckKind(check.kind), warnings=warnings)

    await session.execute(delete(Signal).where(Signal.check_id == check.id))
    for signal in result.signals:
        session.add(
            Signal(
                check_id=check.id,
                signal_id=signal.signal_id,
                source=signal.source,
                impact=signal.impact.value,
                value=signal.value,
            )
        )
    check.report = report.model_dump(mode="json")
    check.risk_level = result.level.value
    check.sources = sources
    return report, warnings


async def _poll_urlscan(
    hub: McpHub,
    scan_uuid: str,
) -> dict[str, Any] | None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + settings.urlscan_poll_timeout_s
    last_data: dict[str, Any] | None = None
    while loop.time() < deadline:
        result = await hub.call("urlscan_result", {"uuid": scan_uuid})
        if result.ok and result.data is not None:
            last_data = result.data
            if result.data.get("ready") is True:
                return result.data
        await asyncio.sleep(2)
    return last_data


async def confirm_pending_action(
    session: AsyncSession,
    action_id: uuid.UUID,
    user_id: uuid.UUID,
    *,
    hub: McpHub | None = None,
) -> ChatResponse:
    hub = hub or mcp_hub
    pair = await get_action_for_user(session, action_id, user_id)
    if pair is None:
        raise ActionNotFoundError("Дію не знайдено")
    action, run = pair

    if action.state in {ActionState.CANCELLED.value, ActionState.EXPIRED.value}:
        raise ActionStateError("Дія скасована або прострочена")
    if action.state == ActionState.DONE.value and action.result:
        return ChatResponse.model_validate(action.result)

    if action.state == ActionState.PENDING.value:
        if action_is_expired(action):
            action.state = ActionState.EXPIRED.value
            await session.commit()
            raise ActionExpiredError("Термін дії підтвердження минув")
        action.state = ActionState.CONFIRMED.value
        await session.commit()

        if action.tool == "vt_submit_url":
            result = await hub.call("vt_submit_url", action.args)
            report = None
            check = await session.get(Check, run.check_id) if run.check_id else None
            if check is not None:
                report = _report_of(check)
            if result.ok:
                action.state = ActionState.DONE.value
                action.result = None
                reply = (
                    "Сканування VirusTotal запущено. Результат може з'явитися не одразу; "
                    "перевірте звіт пізніше."
                )
                status = RunStatus.PARTIAL
                warnings = ["VirusTotal прийняв URL на сканування"]
            else:
                action.state = ActionState.DONE.value
                reply = "Не вдалося запустити сканування VirusTotal."
                status = RunStatus.PARTIAL
                warnings = [result.error_message or result.error_code or "unavailable"]
            remaining = await _remaining_actions(session, run.id)
            run.status = status.value
            run.finished_at = datetime.now(UTC)
            await session.commit()
            response = _response(
                run,
                status=status,
                reply=reply,
                report=report,
                pending=remaining,
                warnings=warnings,
            )
            action.result = response.model_dump(mode="json")
            await session.commit()
            return response

        if action.tool != "urlscan_submit":
            raise ActionStateError("Невідома дія")

        submit = await hub.call("urlscan_submit", action.args)
        scan_uuid = str((submit.data or {}).get("uuid") or "") if submit.ok else ""
        if not submit.ok or not scan_uuid:
            action.state = ActionState.DONE.value
            run.status = RunStatus.PARTIAL.value
            run.finished_at = datetime.now(UTC)
            await session.commit()
            check = await session.get(Check, run.check_id) if run.check_id else None
            response = _response(
                run,
                status=RunStatus.PARTIAL,
                reply="URLScan не прийняв посилання на сканування.",
                report=_report_of(check) if check else None,
                pending=await _remaining_actions(session, run.id),
                warnings=[submit.error_message or submit.error_code or "unavailable"],
            )
            action.result = response.model_dump(mode="json")
            await session.commit()
            return response

        action.args = {**action.args, "uuid": scan_uuid}
        action.state = ActionState.POLLING.value
        run.checkpoint = {**(run.checkpoint or {}), "urlscan_uuid": scan_uuid}
        await session.commit()

    if action.state == ActionState.CONFIRMED.value and not action.args.get("uuid"):
        check = await session.get(Check, run.check_id) if run.check_id else None
        response = _response(
            run,
            status=RunStatus.PARTIAL,
            reply=(
                "Сканування вже підтверджено, але результат ще не збережено. "
                "Повторне сканування не запускається."
            ),
            report=_report_of(check) if check else None,
            pending=await _remaining_actions(session, run.id),
            warnings=["Немає збереженого ідентифікатора URLScan"],
        )
        action.result = response.model_dump(mode="json")
        await session.commit()
        return response

    scan_uuid = str(action.args.get("uuid") or "")
    scan_data = await _poll_urlscan(hub, scan_uuid)
    check = await session.get(Check, run.check_id) if run.check_id else None
    if check is None:
        raise ActionStateError("Перевірку для дії не знайдено")

    if scan_data is None:
        action.state = ActionState.POLLING.value
        report = _report_of(check)
        response = _response(
            run,
            status=RunStatus.PARTIAL,
            reply=(
                "URLScan ще обробляє сканування. Ідентифікатор збережено — "
                "натисніть «Дочитати результат» пізніше."
            ),
            report=report,
            pending=await _remaining_actions(session, run.id),
            warnings=["URLScan не встиг повернути результат за відведений час"],
        )
        action.result = response.model_dump(mode="json")
        run.status = RunStatus.PARTIAL.value
        await session.commit()
        return response

    ready = scan_data.get("ready") is True
    if ready:
        report, warnings = await _update_report_from_scan(session, check, scan_data)
        action.state = ActionState.DONE.value
        run.finished_at = datetime.now(UTC)
        remaining = await _remaining_actions(session, run.id)
        status = RunStatus.AWAITING_CONSENT if remaining else RunStatus.COMPLETED
        reply = "Сканування URLScan завершено. Результат додано до звіту."
        scan_result = scan_data
    else:
        report = _report_of(check) or template_report(
            risk_score([], check.sources or [], []),
            kind=CheckKind(check.kind),
            warnings=["URLScan ще не повернув результат"],
        )
        warnings = ["URLScan ще не повернув результат"]
        remaining = await _remaining_actions(session, run.id)
        status = RunStatus.PARTIAL
        reply = "URLScan ще обробляє сканування. Спробуйте дочитати результат пізніше."
        scan_result = scan_data

    run.status = status.value
    run.checkpoint = {
        **(run.checkpoint or {}),
        "urlscan_uuid": scan_uuid,
        "urlscan_ready": ready,
    }
    await session.commit()
    response = _response(
        run,
        status=status,
        reply=reply,
        report=report,
        pending=remaining,
        warnings=warnings,
        scan_result=scan_result,
    )
    action.result = response.model_dump(mode="json")
    await session.commit()
    return response


async def cancel_pending_action(
    session: AsyncSession,
    action_id: uuid.UUID,
    user_id: uuid.UUID,
) -> None:
    pair = await get_action_for_user(session, action_id, user_id)
    if pair is None:
        raise ActionNotFoundError("Дію не знайдено")
    action, run = pair
    if action.state in {ActionState.PENDING.value, ActionState.POLLING.value}:
        action.state = ActionState.CANCELLED.value
        remaining = await _remaining_actions(session, run.id)
        if not remaining:
            run.status = RunStatus.PARTIAL.value
            run.finished_at = datetime.now(UTC)
        await session.commit()
