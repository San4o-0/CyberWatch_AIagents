from __future__ import annotations

import asyncio
import json
import logging
import re
import time
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.collection import (
    Collected,
    InvalidTargetError,
    RefusedError,
    ToolCaller,
    collect_domain,
    collect_email,
    collect_message,
    collect_url,
    collect_username,
    finish_status,
    merge_model_extras,
    persist_consents,
)
from app.agent.explanation import template_report, validate_explanation
from app.agent.intent import detect_intent, extract_email, extract_first_link, extract_username
from app.agent.limits import RunLimits
from app.agent.model import (
    SYSTEM_PROMPT,
    ModelClient,
    ModelToolCall,
    ModelTurn,
    model_client,
    parse_json_object,
    to_plain_text,
)
from app.agent.registry import TOOLS, allowed_tool_names, model_tool_specs
from app.analysis.abuse import contains_profanity, is_repeat_request
from app.analysis.extract_links import extract_links
from app.analysis.masking import mask_emails_in_text
from app.analysis.normalize_url import InvalidUrlError, normalize_url
from app.analysis.risk_score import RiskResult, risk_score
from app.analysis.ssrf_guard import host_is_public, is_forbidden_target
from app.audit.runner import AuditRefusedError, AuditRunner
from app.config import settings
from app.db.models import (
    AgentRun,
    ChatMessage,
    Check,
    Conversation,
    EngagementRun,
    LabScan,
    PendingAction,
    Signal,
    User,
)
from app.db.session import DB_ERRORS, database_available, safe_rollback
from app.enums import CheckKind, Intent, RiskLevel, RunStatus, UserRole
from app.lab.findings import lab_context, lab_template
from app.mcp_client.client import McpHub, mcp_hub
from app.observability import metrics
from app.observability.logging import trace_id_var
from app.schemas.audit import AuditReport
from app.schemas.chat import ChatResponse, LabOffer, PendingActionOut, Report
from app.services.conversations import (
    audit_context,
    engagement_context,
    get_or_create_conversation,
    latest_context,
    remember_check,
    remember_report,
)
from app.services.rate_limit import check_audit_quota, check_user_quota
from mcp_servers.common.errors import ToolError
from mcp_servers.common.validation import normalize_username

logger = logging.getLogger("cyberwatch.agent")

RISK_LABELS = {
    RiskLevel.LOW: "низький",
    RiskLevel.MEDIUM: "середній",
    RiskLevel.HIGH: "високий",
    RiskLevel.UNKNOWN: "невідомо",
}


DB_DOWN_WARNING = (
    "База даних тимчасово недоступна: перевірку виконано, але її не збережено в історії."
)
NO_DB_CONSENT_WARNING = (
    "Нове сканування за згодою недоступне, поки база даних не працює: згоду ніде зберегти."
)

REPEAT_REPLY = (
    "Я не повторюю фрази на замовлення. Можу перевірити посилання, сайт, пошту або "
    "підозріле повідомлення чи підказати, що робити після шахрайства."
)
PROFANITY_REPLY = (
    "Давайте спілкуватися без лайки. Я допомагаю з кібербезпекою: перевіряю посилання, "
    "сайти, пошту й підозрілі повідомлення та підказую, що робити після шахрайства."
)


def _trace_id() -> str:
    trace_id = trace_id_var.get()
    if not trace_id or trace_id == "-":
        return uuid.uuid4().hex
    return trace_id


class QuotaExceededError(Exception):
    pass


def _assistant_message(turn: ModelTurn) -> dict[str, Any]:
    message: dict[str, Any] = {"role": "assistant", "content": turn.content or ""}
    if turn.tool_calls:
        message["tool_calls"] = [
            {
                "id": call.id,
                "type": "function",
                "function": {"name": call.name, "arguments": call.arguments_json},
            }
            for call in turn.tool_calls
        ]
    return message


def _tool_message(call_id: str, result: Any, ok: bool, error: str | None) -> dict[str, Any]:
    payload: dict[str, Any] = {"untrusted": True}
    if ok:
        payload["data"] = result
    else:
        payload["error"] = error or "tool failed"
    return {
        "role": "tool",
        "tool_call_id": call_id,
        "content": json.dumps(payload, ensure_ascii=False, default=str),
    }


def _small_talk_reply(message: str) -> str:
    lowered = message.lower()
    if any(marker in lowered for marker in ("дякую", "спасибі", "thanks", "thank you")):
        return (
            "Будь ласка! Якщо треба щось перевірити — надішліть посилання, домен, "
            "пошту, нікнейм або текст підозрілого повідомлення."
        )
    if any(marker in lowered for marker in ("до побачення", "бувай", "bye")):
        return (
            "До побачення! Будьте обережні: не переходьте за незнайомими посиланнями "
            "й не вводьте паролі на підозрілих сайтах."
        )
    if re.search(r"\b(ок|ok|добре|зрозуміло|ага|ясно|так|ні)\b", lowered):
        return (
            "Добре! Надішліть посилання, домен, пошту, нікнейм або текст підозрілого "
            "повідомлення — я перевірю й поясню результат."
        )
    return (
        "Вітаю! Я CyberWatch — помічник з кібербезпеки. Можу:\n"
        "• перевірити посилання або домен;\n"
        "• перевірити пошту у відомих витоках;\n"
        "• знайти публічні акаунти за нікнеймом;\n"
        "• проаналізувати підозріле повідомлення;\n"
        "• підказати, що робити після фішингу чи зламу.\n"
        "Надішліть посилання, домен, пошту, нікнейм або текст повідомлення."
    )


def _follow_up_template(context: dict[str, Any]) -> str:
    level = RISK_LABELS.get(RiskLevel(str(context.get("risk_level") or "unknown")), "невідомо")
    lines = [f"Про попередню перевірку «{context.get('target')}»: рівень ризику — {level}."]
    if context.get("summary"):
        lines.append(str(context["summary"]))
    reasons = [str(item["text"]) for item in context.get("findings") or [] if item.get("text")]
    if reasons:
        lines.append("Чому так: " + " ".join(reasons[:3]))
    recommendations = context.get("recommendations") or []
    if recommendations:
        lines.append("Що зробити: " + str(recommendations[0]))
    return "\n".join(lines)


def _advice_template(message: str) -> str:
    lowered = message.lower()
    if "парол" in lowered:
        return (
            "Зробіть це якомога швидше:\n"
            "1. Змініть пароль на цьому сайті, якщо він там використовувався.\n"
            "2. Змініть той самий пароль у пошті, банку та інших важливих сервісах.\n"
            "3. Увімкніть двофакторну автентифікацію всюди, де є можливість.\n"
            "4. Завершіть усі активні сесії та перевірте нещодавні входи.\n"
            "5. Якщо вводили дані картки — зателефонуйте в банк і заблокуйте картку."
        )
    if "двофактор" in lowered or "2fa" in lowered:
        return (
            "Увімкніть двофакторну автентифікацію в налаштуваннях безпеки акаунта. "
            "Найкраще використовувати застосунок-автентифікатор або апаратний ключ, "
            "а не SMS. Збережіть резервні коди в безпечному місці."
        )
    if "банк" in lowered or "картк" in lowered or "грош" in lowered:
        return (
            "Заблокуйте картку в застосунку банку або за офіційним номером гарячої лінії. "
            "Перевірте останні операції, змініть пароль до інтернет-банку та увімкніть 2FA. "
            "Не телефонуйте за номерами з підозрілого повідомлення."
        )
    return (
        "Перевірте адресу сайту вручну, не переходьте за незнайомими посиланнями та не "
        "вводьте пароль або код підтвердження. Для важливих акаунтів увімкніть "
        "двофакторну автентифікацію. Якщо ви вже ввели дані — змініть пароль і "
        "зверніться до служби підтримки сервісу."
    )


class AgentRunner:
    def __init__(
        self,
        limits: RunLimits | None = None,
        *,
        hub: McpHub | None = None,
        model: ModelClient | None = None,
    ) -> None:
        self.limits = limits or RunLimits.from_settings()
        self.hub = hub or mcp_hub
        self.model = model or model_client
        self._tokens_in = 0
        self._tokens_out = 0
        self._cost_usd = 0.0
        self._model_failed = False
        self._budget_hit = False
        self._deadline: float | None = None
        self._model_deadline: float | None = None
        self._explain_over_budget = False
        self._persist = True

    async def run(
        self,
        session: AsyncSession,
        user_id: uuid.UUID,
        message: str,
        conversation_id: uuid.UUID | None = None,
    ) -> ChatResponse:
        self._deadline = time.monotonic() + self.limits.request_timeout_s
        self._model_deadline = time.monotonic() + self.limits.model_budget_s
        if not await database_available(session):
            return await self._run_without_database(session, user_id, message, conversation_id)
        if not await check_user_quota(session, user_id):
            raise QuotaExceededError("Перевищено ліміт запитів на годину")

        conversation = await self._conversation(session, user_id, conversation_id, message)
        history = await self._history(session, conversation.id)
        intent = detect_intent(message)

        run = AgentRun(
            user_id=user_id,
            conversation_id=conversation.id,
            status=RunStatus.RUNNING.value,
            steps=[{"type": "input", "intent": intent.value if intent else "off_topic"}],
            checkpoint={},
            trace_id=_trace_id(),
        )
        session.add(run)
        session.add(
            ChatMessage(
                conversation_id=conversation.id,
                role="user",
                content=mask_emails_in_text(message),
            )
        )
        await session.commit()
        await session.refresh(run)

        try:
            response = await self._execute(
                session,
                run,
                conversation,
                history,
                user_id,
                message,
                intent,
            )
        except Exception as exc:  # noqa: BLE001
            logger.exception("Agent run failed")
            response = self._response(
                run,
                conversation,
                RunStatus.FAILED,
                "Не вдалося завершити перевірку. Спробуйте ще раз трохи пізніше.",
                warnings=[f"Внутрішня помилка: {type(exc).__name__}"],
            )

        run.status = response.status.value
        run.finished_at = datetime.now(UTC)
        run.tokens_in = self._tokens_in
        run.tokens_out = self._tokens_out
        run.cost_usd = Decimal(str(round(self._cost_usd, 6)))
        run.checkpoint = {
            **(run.checkpoint or {}),
            "intent": intent.value if intent else "off_topic",
            "status": response.status.value,
            "model_failed": self._model_failed,
        }
        session.add(
            ChatMessage(
                conversation_id=conversation.id,
                role="assistant",
                content=response.reply,
            )
        )
        conversation.updated_at = datetime.now(UTC)
        metrics.record_run_status(response.status.value)
        metrics.record_cost(self._cost_usd)
        try:
            await session.commit()
        except DB_ERRORS:
            logger.exception("Could not save agent run")
            await safe_rollback(session)
            response.warnings.append(DB_DOWN_WARNING)
        return response

    async def _run_without_database(
        self,
        session: AsyncSession,
        user_id: uuid.UUID,
        message: str,
        conversation_id: uuid.UUID | None,
    ) -> ChatResponse:
        self._persist = False
        intent = detect_intent(message)
        run = AgentRun(
            id=uuid.uuid4(),
            user_id=user_id,
            status=RunStatus.RUNNING.value,
            steps=[{"type": "input", "intent": intent.value if intent else "off_topic"}],
            checkpoint={},
            trace_id=_trace_id(),
        )
        conversation = Conversation(id=conversation_id or uuid.uuid4(), user_id=user_id)
        try:
            response = await self._execute(session, run, conversation, [], user_id, message, intent)
        except Exception as exc:  # noqa: BLE001
            logger.exception("Agent run without database failed")
            response = self._response(
                run,
                conversation,
                RunStatus.FAILED,
                "Не вдалося завершити перевірку. Спробуйте ще раз трохи пізніше.",
                warnings=[f"Внутрішня помилка: {type(exc).__name__}"],
            )
        response.warnings.append(DB_DOWN_WARNING)
        metrics.record_run_status(response.status.value)
        metrics.record_cost(self._cost_usd)
        return response

    async def _execute(
        self,
        session: AsyncSession,
        run: AgentRun,
        conversation: Conversation,
        history: list[dict[str, str]],
        user_id: uuid.UUID,
        message: str,
        intent: Intent | None,
    ) -> ChatResponse:
        has_target = bool(
            extract_first_link(message) or extract_email(message) or extract_username(message)
        )
        if not has_target and is_repeat_request(message):
            return self._filtered(run, conversation, "repeat", REPEAT_REPLY)
        if intent is None:
            if contains_profanity(message):
                return self._filtered(run, conversation, "profanity", PROFANITY_REPLY)
            return self._response(
                run,
                conversation,
                RunStatus.REFUSED,
                "Я допомагаю лише з темами кібербезпеки. Надішліть посилання, домен, "
                "пошту, нікнейм або текст підозрілого повідомлення — чи запитайте, "
                "що робити після фішингу або зламу.",
            )

        if intent is Intent.SMALL_TALK:
            return self._response(
                run,
                conversation,
                RunStatus.COMPLETED,
                _small_talk_reply(message),
            )

        if intent is Intent.HISTORY:
            if not self._persist:
                return self._response(
                    run,
                    conversation,
                    RunStatus.PARTIAL,
                    "Історія тимчасово недоступна: база даних не відповідає. "
                    "Спробуйте трохи пізніше.",
                )
            return await self._history_response(session, run, conversation, user_id)

        if intent is Intent.LAB_REPORT:
            return await self._lab_report_response(session, run, conversation, user_id, message)

        if intent is Intent.FOLLOW_UP:
            # The newest result shown in this chat, whatever tool produced it: a link or
            # message check, a dropped file, a site audit or a vulnerability scan.
            context = (
                await latest_context(session, conversation.id, user_id) if self._persist else None
            )
            if context is not None:
                return await self._follow_up_response(run, conversation, context, message, history)
            # Nothing to follow up on in this chat: answer it as a general question.
            intent = Intent.ADVICE

        if intent is Intent.AUDIT:
            return await self._audit_response(session, run, conversation, user_id, message)

        if intent is Intent.LAB_SCAN:
            return await self._lab_offer_response(session, run, conversation, user_id, message)

        if intent is Intent.ADVICE:
            turn = (
                await self._call_model(
                    lambda: self.model.advice(
                        message,
                        history,
                        session_id=str(conversation.id),
                    )
                )
                if self.model.available
                else None
            )
            reply = to_plain_text(turn.content or "") if turn else ""
            if contains_profanity(reply):
                logger.warning("Model advice contained profanity, using template")
                reply = ""
            return self._response(
                run, conversation, RunStatus.COMPLETED, reply or _advice_template(message)
            )

        caller = ToolCaller(
            self.hub,
            session if self._persist else None,
            max_calls=self.limits.max_tool_calls,
            deadline=self._deadline,
        )

        if intent is Intent.EMAIL:
            email = extract_email(message)
            if email is None:
                return self._response(
                    run,
                    conversation,
                    RunStatus.COMPLETED,
                    "Напишіть, будь ласка, адресу пошти, яку треба перевірити. "
                    "Я не показую її в звіті та не передаю моделі ШІ.",
                )
            try:
                collected = await collect_email(email, caller)
            except InvalidTargetError as exc:
                return self._refused(run, conversation, str(exc))
            return await self._finish_collection(
                session, run, conversation, user_id, collected, caller
            )

        if intent is Intent.USERNAME:
            username = extract_username(message)
            if username is None:
                return self._response(
                    run,
                    conversation,
                    RunStatus.COMPLETED,
                    "Напишіть, будь ласка, нікнейм, який треба перевірити, "
                    "наприклад: «Перевір нікнейм soxoj».",
                )
            try:
                await self._model_tools(intent, message, history, run, caller, target=username)
                collected = await collect_username(username, caller)
            except InvalidTargetError as exc:
                return self._refused(run, conversation, str(exc))
            return await self._finish_collection(
                session, run, conversation, user_id, collected, caller
            )

        if intent is Intent.MESSAGE:
            await self._model_tools(intent, message, history, run, caller, target=message)
            collected = await collect_message(message, caller)
            merge_model_extras(collected, caller)
            return await self._finish_collection(
                session, run, conversation, user_id, collected, caller
            )

        link = extract_first_link(message)
        if link is None:
            hint = (
                "Не бачу посилання в запиті. Додайте URL, наприклад https://example.com."
                if intent is Intent.URL
                else "Не бачу домену в запиті. Напишіть, наприклад, example.com."
            )
            return self._response(run, conversation, RunStatus.REFUSED, hint)
        try:
            normalized = await self._ensure_target(link)
            if intent is Intent.URL:
                await self._model_tools(
                    intent, message, history, run, caller, target=normalized.url
                )
                collected = await collect_url(normalized.url, caller)
            else:
                await self._model_tools(
                    intent, message, history, run, caller, target=normalized.host
                )
                collected = await collect_domain(normalized.host, caller)
        except (InvalidTargetError, RefusedError) as exc:
            return self._refused(run, conversation, str(exc))
        merge_model_extras(collected, caller)
        return await self._finish_collection(session, run, conversation, user_id, collected, caller)

    async def _model_tools(
        self,
        intent: Intent,
        message: str,
        history: list[dict[str, str]],
        run: AgentRun,
        caller: ToolCaller,
        *,
        target: str,
    ) -> None:
        if not self.model.available:
            return
        disabled_servers = {
            name
            for name, state in getattr(self.hub, "status", {}).items()
            if state in {"disabled", "unavailable"}
        }
        tools = [
            spec
            for spec in model_tool_specs(intent)
            if TOOLS[spec["function"]["name"]].server not in disabled_servers
        ]
        if not tools:
            return

        if intent is Intent.MESSAGE:
            links = extract_links(message)
            target_hint = (
                "Перевір кожне посилання з повідомлення (до 5) через доступні інструменти. "
                f"Посилання: {', '.join(links) if links else 'немає'}."
            )
        elif intent is Intent.USERNAME:
            target_hint = (
                f"Перевір публічні акаунти для нікнейма {target} через username_search. "
                "Не роби висновків про особу та не додавай даних, яких немає у відповіді."
            )
        else:
            target_hint = f"Ціль перевірки: {target}."
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": SYSTEM_PROMPT},
            *history,
            {
                "role": "user",
                "content": (
                    f"{message}\n\n{target_hint}\n"
                    "Використай лише дозволені інструменти читання. Не викликай "
                    "vt_submit_url, urlscan_submit або HIBP для URL."
                ),
            },
        ]
        seen: set[tuple[str, str]] = set()
        offered = {spec["function"]["name"] for spec in tools}
        caller.actor = "model"
        try:
            for step in range(1, self.limits.max_model_steps + 1):
                started = time.monotonic()
                turn = await self._call_model(
                    lambda: self.model.chat(
                        messages,
                        tools=tools,
                        session_id=str(run.conversation_id or run.id),
                    ),
                    stage="tools",
                    run=run,
                )
                if turn is None:
                    break
                run.steps = [
                    *(run.steps or []),
                    {
                        "type": "model",
                        "step": step,
                        "tool_calls": [call.name for call in turn.tool_calls],
                        "tokens_in": turn.tokens_in,
                        "tokens_out": turn.tokens_out,
                        "cost_usd": round(turn.cost_usd, 6),
                        "duration_ms": round((time.monotonic() - started) * 1000),
                    },
                ]
                messages.append(_assistant_message(turn))
                if not turn.tool_calls:
                    break
                executed = 0
                for call in turn.tool_calls:
                    error = await self._execute_model_call(intent, call, caller, seen, messages)
                    if error is None:
                        executed += 1
                    else:
                        messages.append(_tool_message(call.id, None, False, error))
                if self._budget_hit or not executed:
                    break
                # Single-target checks: once every offered tool has run, another model turn
                # cannot add a call (repeats are blocked), it would only cost time.
                if intent is not Intent.MESSAGE and offered <= {name for name, _ in seen}:
                    break
        finally:
            caller.actor = "code"

    async def _execute_model_call(
        self,
        intent: Intent,
        call: ModelToolCall,
        caller: ToolCaller,
        seen: set[tuple[str, str]],
        messages: list[dict[str, Any]],
    ) -> str | None:
        if call.name not in allowed_tool_names(intent) or TOOLS[call.name].side_effect:
            return "Інструмент недоступний для цього запиту"
        if caller.external_calls >= self.limits.max_tool_calls:
            self._budget_hit = True
            return "Ліміт викликів інструментів вичерпано"
        args = await self._canonical_arguments(call.name, call.arguments)
        if args is None:
            return "Некоректні аргументи"
        key = (call.name, json.dumps(args, sort_keys=True, ensure_ascii=False))
        if key in seen:
            return "Повторний виклик з тими самими аргументами заблоковано"
        seen.add(key)
        result = await caller.call(call.name, args)
        messages.append(
            _tool_message(
                call.id,
                result.data if result.ok else None,
                result.ok,
                result.error_message,
            )
        )
        return None

    async def _canonical_arguments(self, tool: str, args: dict[str, Any]) -> dict[str, Any] | None:
        try:
            if tool == "vt_url_report":
                normalized = await self._ensure_target(str(args.get("url") or ""))
                return {"url": normalized.url}
            if tool == "urlscan_search":
                query = str(args.get("query") or "").strip().removeprefix("domain:")
                normalized = await self._ensure_target(
                    query if "://" in query else f"https://{query}"
                )
                return {"query": normalized.registrable_domain or normalized.host}
            if tool in {"vt_domain_report", "domain_rdap", "domain_dns"}:
                domain = str(args.get("domain") or "").strip()
                normalized = await self._ensure_target(
                    domain if "://" in domain else f"https://{domain}"
                )
                return {"domain": normalized.registrable_domain or normalized.host}
            if tool == "urlscan_result":
                return {"uuid": str(uuid.UUID(str(args.get("uuid") or "")))}
            if tool == "username_search":
                return {"username": normalize_username(str(args.get("username") or ""))}
        except InvalidTargetError, RefusedError, ToolError, ValueError:
            return None
        return None

    async def _ensure_target(self, value: str) -> Any:
        try:
            normalized = normalize_url(value)
        except InvalidUrlError as exc:
            raise InvalidTargetError(str(exc)) from exc
        if is_forbidden_target(normalized.scheme, normalized.host):
            raise RefusedError("Внутрішні та службові адреси заборонені")
        public = await host_is_public(normalized.host)
        if public is False:
            raise RefusedError("Адреса вказує на внутрішню або приватну мережу")
        return normalized

    async def _finish_collection(
        self,
        session: AsyncSession,
        run: AgentRun,
        conversation: Conversation,
        user_id: uuid.UUID,
        collected: Collected,
        caller: ToolCaller,
    ) -> ChatResponse:
        risk: RiskResult = risk_score(
            collected.signals,
            collected.sources_answered,
            collected.sources_failed,
        )
        explain_started = time.monotonic()
        report, explanation = await self._build_report(
            collected,
            risk,
            session_id=str(conversation.id),
            run=run,
        )
        explain_ms = round((time.monotonic() - explain_started) * 1000)
        warnings = [*collected.warnings]

        pending: list[PendingActionOut] = []
        if self._persist:
            check = Check(
                user_id=user_id,
                conversation_id=conversation.id,
                kind=collected.kind.value,
                target_display=collected.target_display,
                target_hash=collected.target_hash,
                risk_level=risk.level.value,
                report=report.model_dump(mode="json"),
                sources=report.sources,
            )
            session.add(check)
            await session.flush()
            remember_check(session, conversation.id, check.id)
            for signal in risk.signals:
                session.add(
                    Signal(
                        check_id=check.id,
                        signal_id=signal.signal_id,
                        source=signal.source,
                        impact=signal.impact.value,
                        value=signal.value,
                    )
                )
            run.check_id = check.id
            run.checkpoint = {**(run.checkpoint or {}), "check_id": str(check.id)}

            actions: list[PendingAction] = await persist_consents(
                session, run.id, collected.consents
            )
            pending = [
                PendingActionOut(
                    id=action.id,
                    tool=action.tool,
                    target_display=action.target_display,
                    explanation=action.explanation,
                    expires_at=action.expires_at,
                )
                for action in actions
            ]
        elif collected.consents:
            collected.consents = []
            finish_status(collected)
            warnings.append(NO_DB_CONSENT_WARNING)

        status = collected.status
        if self._budget_hit or caller.limit_hit:
            status = RunStatus.BUDGET_EXCEEDED
        if collected.consents:
            reply = (
                "Я підготував попередній звіт. Щоб перевірити посилання у зовнішньому "
                "сервісі, потрібна ваша згода — перегляньте картку нижче."
            )
        elif status is RunStatus.PARTIAL:
            reply = "Звіт готовий, але частина джерел була недоступна."
        elif status is RunStatus.BUDGET_EXCEEDED:
            reply = "Звіт готовий, але ліміт перевірок вичерпано."
        else:
            reply = ""

        run.steps = [
            *(run.steps or []),
            *caller.trace,
            {"type": "explanation", "result": explanation, "duration_ms": explain_ms},
            {
                "type": "result",
                "kind": collected.kind.value,
                "risk": risk.level.value,
                "signals": [signal.signal_id for signal in risk.signals],
                "sources_answered": collected.sources_answered,
                "sources_failed": collected.sources_failed,
            },
        ]
        run.checkpoint = {
            **(run.checkpoint or {}),
            "risk": risk.level.value,
            "status": status.value,
        }
        return self._response(
            run,
            conversation,
            status,
            reply,
            report=report,
            pending_actions=pending,
            warnings=warnings,
            target_display=collected.target_display,
        )

    async def _build_report(
        self,
        collected: Collected,
        risk: RiskResult,
        *,
        session_id: str,
        run: AgentRun | None = None,
    ) -> tuple[Report, str]:
        template = template_report(risk, kind=collected.kind, warnings=collected.warnings)
        if not self.model.available:
            return template, "template"
        if self._budget_hit:
            return template, "skipped_budget"
        turn = await self._call_model(
            lambda: self.model.explain(
                level=risk.level,
                kind=collected.kind,
                signals=risk.signals,
                sources=risk.sources_answered,
                warnings=collected.warnings,
                message_text=collected.message_text,
                session_id=session_id,
            ),
            run=run,
        )
        if turn is None:
            if self._explain_over_budget:
                return template, "over_latency_budget"
            return template, "skipped_budget" if self._budget_hit else "unavailable"
        raw = parse_json_object(turn.content or "")
        report = (
            validate_explanation(
                raw,
                risk.signals,
                level=risk.level,
                sources=risk.sources_answered,
                sources_failed=risk.sources_failed,
                message_text=collected.message_text,
            )
            if raw is not None
            else None
        )
        if report is None:
            logger.warning("Model explanation rejected, using template report")
            return template, "rejected"
        if collected.kind is CheckKind.USERNAME and report.account_source is None:
            report.account_source = "Maigret"
            if report.account_count is None:
                report.account_count = 0
        return report, "model"

    async def _history_response(
        self,
        session: AsyncSession,
        run: AgentRun,
        conversation: Conversation,
        user_id: uuid.UUID,
    ) -> ChatResponse:
        checks = (
            await session.scalars(
                select(Check)
                .where(Check.user_id == user_id)
                .order_by(Check.created_at.desc())
                .limit(10)
            )
        ).all()
        if not checks:
            reply = "У вас ще немає збережених перевірок."
        else:
            lines = ["Ось ваші останні перевірки:"]
            for check in checks:
                created = check.created_at.strftime("%d.%m.%Y %H:%M") if check.created_at else ""
                lines.append(
                    f"• {created} — {check.target_display} — "
                    f"ризик: {RISK_LABELS.get(RiskLevel(check.risk_level), check.risk_level)}"
                )
            reply = "\n".join(lines)
        return self._response(run, conversation, RunStatus.COMPLETED, reply)

    def _filtered(
        self,
        run: AgentRun,
        conversation: Conversation,
        reason: str,
        reply: str,
    ) -> ChatResponse:
        run.steps = [*(run.steps or []), {"type": "filter", "reason": reason}]
        return self._response(run, conversation, RunStatus.REFUSED, reply)

    def _refused(
        self,
        run: AgentRun,
        conversation: Conversation,
        reason: str,
    ) -> ChatResponse:
        return self._response(
            run,
            conversation,
            RunStatus.REFUSED,
            f"Перевірку скасовано: {reason}. Зовнішні сервіси не викликалися.",
        )

    def _response(
        self,
        run: AgentRun,
        conversation: Conversation,
        status: RunStatus,
        reply: str,
        *,
        report: Report | None = None,
        pending_actions: list[PendingActionOut] | None = None,
        warnings: list[str] | None = None,
        target_display: str | None = None,
        audit_report: AuditReport | None = None,
        lab_offer: LabOffer | None = None,
        scan_result: dict[str, object] | None = None,
    ) -> ChatResponse:
        return ChatResponse(
            run_id=run.id,
            conversation_id=conversation.id,
            status=status,
            reply=reply,
            report=report,
            pending_actions=pending_actions or [],
            trace_id=run.trace_id,
            warnings=warnings or [],
            target_display=target_display,
            audit_report=audit_report,
            lab_offer=lab_offer,
            scan_result=scan_result,
        )

    def _remaining(self, stage: str) -> tuple[float, bool]:
        """Seconds left for a model call and whether the soft model budget is the limit."""
        now = time.monotonic()
        request_left = (
            self._deadline - now
            if self._deadline is not None
            else float(self.limits.request_timeout_s)
        )
        if self._model_deadline is None:
            return request_left, False
        model_left = self._model_deadline - now
        if stage == "tools":
            model_left -= self.limits.explain_reserve_s
        if model_left < request_left:
            return model_left, True
        return request_left, False

    async def _follow_up_response(
        self,
        run: AgentRun,
        conversation: Conversation,
        context: dict[str, Any],
        message: str,
        history: list[dict[str, str]],
    ) -> ChatResponse:
        turn = (
            await self._call_model(
                lambda: self.model.follow_up(
                    message, context, history, session_id=str(conversation.id)
                )
            )
            if self.model.available
            else None
        )
        reply = to_plain_text(turn.content or "") if turn else ""
        if contains_profanity(reply):
            reply = ""
        run.steps = [
            *(run.steps or []),
            {
                "type": "follow_up",
                "kind": context.get("kind"),
                "by": "model" if reply else "template",
            },
        ]
        return self._response(
            run, conversation, RunStatus.COMPLETED, reply or _follow_up_template(context)
        )

    async def _audit_response(
        self,
        session: AsyncSession,
        run: AgentRun,
        conversation: Conversation,
        user_id: uuid.UUID,
        message: str,
    ) -> ChatResponse:
        """The passive site audit from the «Аудит сайту» page, asked for in the chat."""
        link = extract_first_link(message)
        if link is None:
            return self._response(
                run,
                conversation,
                RunStatus.REFUSED,
                "Не бачу адреси сайту. Напишіть, наприклад: «аудит https://example.com».",
            )
        if not self._persist:
            return self._response(
                run,
                conversation,
                RunStatus.PARTIAL,
                "Аудит сайту зараз недоступний: база даних не відповідає. Можу перевірити "
                "посилання як звичайно — надішліть його без слова «аудит».",
            )
        if not await check_audit_quota(session, user_id):
            return self._response(
                run,
                conversation,
                RunStatus.BUDGET_EXCEEDED,
                "Перевищено ліміт аудитів на годину. Спробуйте пізніше.",
            )
        try:
            audit = await AuditRunner(hub=self.hub).run(session, user_id, link)
        except AuditRefusedError as exc:
            return self._refused(run, conversation, str(exc))
        report = audit.report
        if report is None:
            return self._refused(run, conversation, "; ".join(audit.warnings) or "аудит не вдався")
        remember_report(
            session,
            conversation.id,
            audit_context(audit.target_display, audit.status.value, report),
        )
        run.steps = [
            *(run.steps or []),
            {"type": "audit", "audit_id": str(audit.audit_id), "risk": report.risk_level.value},
        ]
        reply = (
            "Аудит сайту готовий: це пасивна перевірка заголовків безпеки, HTTPS, DNS і "
            "приватності без жодних атак."
        )
        if audit.status is RunStatus.PARTIAL:
            reply += " Частина джерел була недоступна."
        return self._response(
            run,
            conversation,
            audit.status,
            reply,
            warnings=audit.warnings,
            target_display=audit.target_display,
            audit_report=report,
            scan_result=audit.scan_result,
        )

    async def _lab_offer_response(
        self,
        session: AsyncSession,
        run: AgentRun,
        conversation: Conversation,
        user_id: uuid.UUID,
        message: str,
    ) -> ChatResponse:
        """An active ZAP scan asked for in the chat. Nothing starts here: the reply carries
        an offer, and the scan runs through /lab/scan after the user confirms it, with the
        same role, confirmation and quota checks as the «Оцінка сайту» page."""
        target = extract_first_link(message)
        if target is None:
            return self._response(
                run,
                conversation,
                RunStatus.REFUSED,
                "Не бачу адреси сайту. Напишіть, наприклад: "
                "«повне сканування https://example.com».",
            )
        passive = f"Можу зробити пасивний аудит без атак: напишіть «аудит {target}»."
        if not settings.lab_mode:
            return self._response(
                run,
                conversation,
                RunStatus.REFUSED,
                f"Повне сканування вимкнене на цьому сервері (LAB_MODE=false). {passive}",
            )
        if settings.lab_require_operator_role:
            user = await session.get(User, user_id) if self._persist else None
            if user is None or user.role != UserRole.LAB_OPERATOR:
                return self._response(
                    run,
                    conversation,
                    RunStatus.REFUSED,
                    "Активний скан вразливостей дозволено лише ролі «оператор лабораторії»: "
                    f"він надсилає сайту тестові атаки. {passive}",
                )
        run.steps = [*(run.steps or []), {"type": "lab_offer", "target": target}]
        return self._response(
            run,
            conversation,
            RunStatus.AWAITING_CONSENT,
            "Повне сканування — активна перевірка: ZAP надсилає сайту тестові запити "
            "(SQL-ін'єкції, XSS, обхід шляхів) і триває 2–4 хвилини. Запускайте його лише "
            "для сайту, на який маєте письмовий дозвіл власника. Підтвердьте в картці "
            "нижче — без підтвердження нічого не запускається.",
            target_display=target,
            lab_offer=LabOffer(target=target),
        )

    async def _lab_report_response(
        self,
        session: AsyncSession,
        run: AgentRun,
        conversation: Conversation,
        user_id: uuid.UUID,
        message: str,
    ) -> ChatResponse:
        """Explain the newest site result: a ZAP scan or the owner's posture check."""
        scan = (
            await session.scalar(
                select(LabScan)
                .where(LabScan.user_id == user_id)
                .order_by(LabScan.created_at.desc())
                .limit(1)
            )
            if self._persist
            else None
        )
        posture = (
            await session.scalar(
                select(EngagementRun)
                .where(EngagementRun.user_id == user_id)
                .order_by(EngagementRun.created_at.desc())
                .limit(1)
            )
            if self._persist
            else None
        )
        if posture is not None and (
            scan is None
            or (posture.created_at and scan.created_at and posture.created_at > scan.created_at)
        ):
            return await self._posture_report_response(run, conversation, posture, message)
        if scan is None:
            return self._response(
                run,
                conversation,
                RunStatus.COMPLETED,
                "У вас ще немає сканів вразливостей. Напишіть «повне сканування https://…» "
                "або скористайтесь сторінкою «Для власників сайтів», після чого я поясню "
                "результат.",
            )
        report = scan.report or {}
        context = lab_context(
            scan.target_display, scan.status, scan.risk_level, list(report.get("alerts") or [])
        )
        turn = (
            await self._call_model(
                lambda: self.model.lab_explain(message, context, session_id=str(conversation.id))
            )
            if self.model.available
            else None
        )
        reply = to_plain_text(turn.content or "") if turn else ""
        if contains_profanity(reply):
            reply = ""
        run.steps = [
            *(run.steps or []),
            {"type": "lab_report", "scan_id": str(scan.id), "by": "model" if reply else "template"},
        ]
        return self._response(
            run, conversation, RunStatus.COMPLETED, reply or lab_template(context)
        )

    async def _posture_report_response(
        self,
        run: AgentRun,
        conversation: Conversation,
        posture: EngagementRun,
        message: str,
    ) -> ChatResponse:
        context = engagement_context(posture.target_display, posture.status, posture.report or {})
        turn = (
            await self._call_model(
                lambda: self.model.engagement_chat(
                    message, context, [], session_id=str(conversation.id)
                )
            )
            if self.model.available
            else None
        )
        reply = to_plain_text(turn.content or "") if turn else ""
        if contains_profanity(reply):
            reply = ""
        run.steps = [
            *(run.steps or []),
            {
                "type": "lab_report",
                "engagement_run_id": str(posture.id),
                "by": "model" if reply else "template",
            },
        ]
        return self._response(
            run, conversation, RunStatus.COMPLETED, reply or _follow_up_template(context)
        )

    async def _call_model(
        self,
        request: Callable[[], Awaitable[ModelTurn | None]],
        *,
        stage: str = "explain",
        run: AgentRun | None = None,
    ) -> ModelTurn | None:
        remaining, soft = self._remaining(stage)
        if self._cost_usd >= self.limits.max_cost_usd:
            self._budget_hit = True
            return None
        if remaining > 0:
            try:
                async with asyncio.timeout(remaining):
                    turn = await request()
            except TimeoutError:
                turn = None
            else:
                if turn is None:
                    self._model_failed = True
                    return None
                self._account(turn)
                return turn
        if soft:
            self._model_budget_spent(stage, run)
        else:
            self._budget_hit = True
        return None

    def _model_budget_spent(self, stage: str, run: AgentRun | None) -> None:
        """Tool selection over budget: the code-only collection continues and the
        explanation keeps its reserve. Explanation over budget: the template report is used."""
        if run is not None:
            run.steps = [*(run.steps or []), {"type": "model_budget", "stage": stage}]
        if stage != "tools":
            self._explain_over_budget = True

    def _account(self, turn: ModelTurn) -> None:
        self._tokens_in += turn.tokens_in
        self._tokens_out += turn.tokens_out
        self._cost_usd += turn.cost_usd
        if self._cost_usd >= self.limits.max_cost_usd:
            self._budget_hit = True

    async def _conversation(
        self,
        session: AsyncSession,
        user_id: uuid.UUID,
        conversation_id: uuid.UUID | None,
        message: str,
    ) -> Conversation:
        return await get_or_create_conversation(session, user_id, conversation_id, message)

    async def _history(
        self,
        session: AsyncSession,
        conversation_id: uuid.UUID,
    ) -> list[dict[str, str]]:
        # Service «context» messages are data for follow-ups, never turns of the dialogue.
        messages = (
            await session.scalars(
                select(ChatMessage)
                .where(
                    ChatMessage.conversation_id == conversation_id,
                    ChatMessage.role.in_(("user", "assistant")),
                )
                .order_by(ChatMessage.created_at.desc())
                .limit(settings.max_context_messages)
            )
        ).all()
        return [
            {"role": message.role, "content": message.content} for message in reversed(messages)
        ]


def _kind_for_intent(intent: Intent) -> CheckKind:
    return {
        Intent.URL: CheckKind.URL,
        Intent.DOMAIN: CheckKind.DOMAIN,
        Intent.EMAIL: CheckKind.EMAIL,
        Intent.MESSAGE: CheckKind.MESSAGE,
        Intent.USERNAME: CheckKind.USERNAME,
        Intent.SMALL_TALK: CheckKind.MESSAGE,
    }.get(intent, CheckKind.MESSAGE)


async def confirm_action(
    session: AsyncSession,
    action_id: uuid.UUID,
    user_id: uuid.UUID,
    *,
    hub: McpHub | None = None,
) -> ChatResponse:
    from app.agent.actions import confirm_pending_action

    return await confirm_pending_action(session, action_id, user_id, hub=hub or mcp_hub)
