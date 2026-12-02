from __future__ import annotations

import json
import logging
import uuid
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
    collected_from_invocations,
    persist_consents,
)
from app.agent.explanation import template_report, validate_explanation
from app.agent.intent import detect_intent, extract_email, extract_first_link
from app.agent.limits import RunLimits
from app.agent.model import SYSTEM_PROMPT, ModelClient, ModelTurn, model_client
from app.agent.registry import TOOLS, allowed_tool_names, model_tool_specs
from app.analysis.extract_links import extract_links
from app.analysis.message_cues import detect_cues
from app.analysis.normalize_url import InvalidUrlError, normalize_url
from app.analysis.risk_score import RiskResult, risk_score
from app.analysis.ssrf_guard import host_is_public, is_forbidden_target
from app.config import settings
from app.db.models import AgentRun, ChatMessage, Check, Conversation, PendingAction, Signal
from app.enums import CheckKind, Intent, RiskLevel, RunStatus
from app.mcp_client.client import McpHub, mcp_hub
from app.observability import metrics
from app.observability.logging import trace_id_var
from app.schemas.chat import ChatResponse, PendingActionOut, Report
from app.services.rate_limit import check_user_quota

logger = logging.getLogger("cyberwatch.agent")

RISK_LABELS = {
    RiskLevel.LOW: "низький",
    RiskLevel.MEDIUM: "середній",
    RiskLevel.HIGH: "високий",
    RiskLevel.UNKNOWN: "невідомо",
}


class QuotaExceededError(Exception):
    pass


class ConversationNotFoundError(Exception):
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


def _masked_args(tool: str, args: dict[str, Any]) -> dict[str, Any]:
    if tool == "hibp_breaches":
        return {"email": "***"}
    return {key: value for key, value in args.items() if key not in {"email"}}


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

    async def run(
        self,
        session: AsyncSession,
        user_id: uuid.UUID,
        message: str,
        conversation_id: uuid.UUID | None = None,
    ) -> ChatResponse:
        if not await check_user_quota(session, user_id):
            raise QuotaExceededError("Перевищено ліміт запитів на годину")

        conversation = await self._conversation(session, user_id, conversation_id, message)
        history = await self._history(session, conversation.id)
        intent = detect_intent(message)

        trace_id = trace_id_var.get()
        if not trace_id or trace_id == "-":
            trace_id = uuid.uuid4().hex
        run = AgentRun(
            user_id=user_id,
            conversation_id=conversation.id,
            status=RunStatus.RUNNING.value,
            steps=[{"type": "input", "intent": intent.value if intent else "off_topic"}],
            checkpoint={},
            trace_id=trace_id,
        )
        session.add(run)
        session.add(
            ChatMessage(
                conversation_id=conversation.id,
                role="user",
                content=message,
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
        await session.commit()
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
        if intent is None:
            return self._response(
                run,
                conversation,
                RunStatus.REFUSED,
                "Я допомагаю лише з темами кібербезпеки: посилання, сайти, домени, пошта, "
                "підозрілі повідомлення, паролі та двофакторна автентифікація.",
            )

        if intent is Intent.HISTORY:
            return await self._history_response(session, run, conversation, user_id)

        if intent is Intent.ADVICE:
            reply = await self.model.advice(message, history)
            if reply is None:
                self._model_failed = self.model.available
                reply = _advice_template(message)
            return self._response(run, conversation, RunStatus.COMPLETED, reply)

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
            collected = await collect_email(email, ToolCaller(self.hub, session))
            return await self._finish_collection(session, run, conversation, user_id, collected)

        if intent is Intent.URL:
            link = extract_first_link(message)
            if link is None:
                return self._response(
                    run,
                    conversation,
                    RunStatus.REFUSED,
                    "Не бачу посилання в запиті. Додайте URL, наприклад https://example.com.",
                )
            try:
                normalized = await self._ensure_target(link)
            except (InvalidTargetError, RefusedError) as exc:
                return self._refused(run, conversation, str(exc))
            url_collected = await self._collect_with_model(
                session,
                intent,
                normalized.url,
                message,
                history,
                run,
                tool_target=normalized.url,
            )
            if url_collected is None:
                try:
                    url_collected = await collect_url(normalized.url, ToolCaller(self.hub, session))
                except (InvalidTargetError, RefusedError) as exc:
                    return self._refused(run, conversation, str(exc))
            return await self._finish_collection(session, run, conversation, user_id, url_collected)

        if intent is Intent.DOMAIN:
            link = extract_first_link(message)
            if link is None:
                return self._response(
                    run,
                    conversation,
                    RunStatus.REFUSED,
                    "Не бачу домену в запиті. Напишіть, наприклад, example.com.",
                )
            try:
                normalized = await self._ensure_target(link)
            except (InvalidTargetError, RefusedError) as exc:
                return self._refused(run, conversation, str(exc))
            host = normalized.host
            domain_collected = await self._collect_with_model(
                session,
                intent,
                host,
                message,
                history,
                run,
                tool_target=host,
            )
            if domain_collected is None:
                try:
                    domain_collected = await collect_domain(host, ToolCaller(self.hub, session))
                except (InvalidTargetError, RefusedError) as exc:
                    return self._refused(run, conversation, str(exc))
            return await self._finish_collection(
                session, run, conversation, user_id, domain_collected
            )

        if intent is Intent.MESSAGE:
            message_collected = await self._collect_with_model(
                session,
                intent,
                message,
                message,
                history,
                run,
                tool_target=message,
            )
            if message_collected is None:
                message_collected = await collect_message(message, ToolCaller(self.hub, session))
            return await self._finish_collection(
                session, run, conversation, user_id, message_collected
            )

        return self._response(
            run,
            conversation,
            RunStatus.REFUSED,
            "Не вдалося визначити, що саме перевірити. Опишіть ситуацію або додайте посилання.",
        )

    async def _collect_with_model(
        self,
        session: AsyncSession,
        intent: Intent,
        target: str,
        message: str,
        history: list[dict[str, str]],
        run: AgentRun,
        *,
        tool_target: str,
    ) -> Collected | None:
        if not self.model.available:
            return None
        tools = model_tool_specs(intent)
        if not tools:
            return None

        caller = ToolCaller(self.hub, session)
        if intent is Intent.MESSAGE:
            links = extract_links(message)
            target_hint = (
                "Перевір кожне посилання з повідомлення (до 5) через доступні інструменти. "
                f"Посилання: {', '.join(links) if links else 'немає'}."
            )
        else:
            target_hint = f"Ціль перевірки: {tool_target}."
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
        for _step in range(self.limits.max_model_steps):
            if self._cost_usd >= self.limits.max_cost_usd:
                self._budget_hit = True
                break
            turn = await self.model.chat(messages, tools=tools)
            if turn is None:
                self._model_failed = True
                break
            self._account(turn)
            messages.append(_assistant_message(turn))
            if not turn.tool_calls:
                break
            executed_this_step = 0
            for call in turn.tool_calls:
                if caller.external_calls >= self.limits.max_tool_calls:
                    self._budget_hit = True
                    break
                if call.name not in allowed_tool_names(intent) or TOOLS[call.name].side_effect:
                    messages.append(
                        _tool_message(
                            call.id, None, False, "Інструмент недоступний для цього запиту"
                        )
                    )
                    continue
                canonical = (
                    call.name,
                    json.dumps(
                        call.arguments, sort_keys=True, ensure_ascii=False, separators=(",", ":")
                    ),
                )
                if canonical in seen:
                    messages.append(
                        _tool_message(
                            call.id,
                            None,
                            False,
                            "Повторний виклик з тими самими аргументами заблоковано",
                        )
                    )
                    continue
                seen.add(canonical)
                if not await self._valid_tool_arguments(call.name, call.arguments):
                    messages.append(_tool_message(call.id, None, False, "Некоректні аргументи"))
                    continue
                result = await caller.call(call.name, call.arguments)
                executed_this_step += 1
                messages.append(
                    _tool_message(
                        call.id,
                        result.data if result.ok else None,
                        result.ok,
                        result.error_message,
                    )
                )
                run.steps = [
                    *(run.steps or []),
                    {
                        "type": "tool",
                        "tool": call.name,
                        "args": _masked_args(call.name, call.arguments),
                        "ok": result.ok,
                        "error": result.error_code,
                    },
                ]
            if not executed_this_step:
                break

        await self._ensure_core_tools(intent, tool_target, caller)
        cues = detect_cues(message) if intent is Intent.MESSAGE else None
        collected = collected_from_invocations(
            kind=_kind_for_intent(intent),
            target=tool_target,
            invocations=caller.invocations,
            message_text=message if intent is Intent.MESSAGE else None,
            cues=cues,
        )
        if collected is None:
            self._model_failed = True
        else:
            collected.evidence["model_tool_calls"] = caller.external_calls
        return collected

    async def _ensure_core_tools(
        self,
        intent: Intent,
        target: str,
        caller: ToolCaller,
    ) -> None:
        def called(tool: str, predicate: Any = None) -> bool:
            return any(
                invocation.tool == tool and (predicate is None or predicate(invocation.args))
                for invocation in caller.invocations
            )

        async def call_if_missing(tool: str, args: dict[str, Any], predicate: Any = None) -> None:
            if caller.external_calls >= self.limits.max_tool_calls:
                self._budget_hit = True
                return
            if called(tool, predicate):
                return
            await caller.call(tool, args)

        if intent is Intent.URL:
            normalized = await self._ensure_target(target)
            domain = normalized.registrable_domain or normalized.host
            await call_if_missing(
                "vt_url_report",
                {"url": normalized.url},
                lambda args: args.get("url") == normalized.url,
            )
            await call_if_missing("urlscan_search", {"query": domain})
            await call_if_missing("vt_domain_report", {"domain": domain})
            await call_if_missing("domain_rdap", {"domain": domain})
            await call_if_missing("domain_dns", {"domain": domain})
            return

        if intent is Intent.DOMAIN:
            normalized = await self._ensure_target(f"https://{target}")
            domain = normalized.registrable_domain or normalized.host
            await call_if_missing("vt_domain_report", {"domain": domain})
            await call_if_missing("domain_rdap", {"domain": domain})
            await call_if_missing("domain_dns", {"domain": domain})
            return

        if intent is Intent.MESSAGE:
            for link in extract_links(target)[:5]:
                try:
                    normalized = normalize_url(link)
                except InvalidUrlError:
                    continue
                await call_if_missing(
                    "vt_url_report",
                    {"url": normalized.url},
                    lambda args, value=normalized.url: args.get("url") == value,
                )

    async def _valid_tool_arguments(self, tool: str, args: dict[str, Any]) -> bool:
        try:
            if tool in {"vt_url_report", "vt_submit_url"}:
                await self._ensure_target(str(args.get("url") or ""))
            elif tool == "urlscan_search":
                query = str(args.get("query") or "")
                if query.startswith(("http://", "https://")):
                    await self._ensure_target(query)
                else:
                    await self._ensure_target(f"https://{query.removeprefix('domain:')}")
            elif tool in {"vt_domain_report", "domain_rdap", "domain_dns"}:
                await self._ensure_target(f"https://{args.get('domain') or ''}")
            elif tool == "urlscan_result":
                uuid.UUID(str(args.get("uuid") or ""))
            else:
                return False
        except (InvalidTargetError, RefusedError, ValueError):
            return False
        return True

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
    ) -> ChatResponse:
        risk: RiskResult = risk_score(
            collected.signals,
            collected.sources_answered,
            collected.sources_failed,
        )
        report, explanation_warning = await self._build_report(collected, risk)
        warnings = [*collected.warnings]
        if explanation_warning:
            warnings.append(explanation_warning)
            if self.model.available and not collected.consents:
                collected.status = RunStatus.PARTIAL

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

        actions: list[PendingAction] = await persist_consents(session, run.id, collected.consents)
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

        status = collected.status
        if self._budget_hit:
            status = RunStatus.BUDGET_EXCEEDED
        if collected.consents:
            reply = (
                "Я підготував попередній звіт. Щоб перевірити посилання у зовнішньому "
                "сервісі, потрібна ваша згода — перегляньте картку нижче."
            )
        elif status is RunStatus.PARTIAL:
            reply = "Звіт готовий, але частина джерел була недоступна."
        else:
            reply = "Звіт готовий. Перегляньте рівень ризику, знайдені ознаки та поради."

        run.steps = [
            *(run.steps or []),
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
            "check_id": str(check.id),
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
        )

    async def _build_report(
        self,
        collected: Collected,
        risk: RiskResult,
    ) -> tuple[Report, str | None]:
        if self.model.available:
            raw = await self.model.explain(
                level=risk.level,
                kind=collected.kind,
                signals=risk.signals,
                sources=risk.sources_answered,
                warnings=collected.warnings,
                message_text=collected.message_text,
            )
            if raw is not None:
                report = validate_explanation(
                    raw,
                    risk.signals,
                    level=risk.level,
                    sources=risk.sources_answered,
                    message_text=collected.message_text,
                )
                if report is not None:
                    return report, None
            self._model_failed = True
            return (
                template_report(risk, kind=collected.kind, warnings=collected.warnings),
                "Пояснення ШІ не пройшло перевірку, тому показано шаблонний звіт.",
            )
        return template_report(risk, kind=collected.kind, warnings=collected.warnings), None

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
        )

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
        if conversation_id is not None:
            conversation = await session.get(Conversation, conversation_id)
            if conversation is None or conversation.user_id != user_id:
                raise ConversationNotFoundError("Розмову не знайдено")
            return conversation
        title = " ".join(message.strip().split())[:80]
        conversation = Conversation(user_id=user_id, title=title or "Нова розмова")
        session.add(conversation)
        await session.flush()
        return conversation

    async def _history(
        self,
        session: AsyncSession,
        conversation_id: uuid.UUID,
    ) -> list[dict[str, str]]:
        messages = (
            await session.scalars(
                select(ChatMessage)
                .where(ChatMessage.conversation_id == conversation_id)
                .order_by(ChatMessage.created_at.desc())
                .limit(settings.max_context_messages)
            )
        ).all()
        return [
            {"role": message.role, "content": message.content}
            for message in reversed(messages)
            if message.role in {"user", "assistant"}
        ]


def _kind_for_intent(intent: Intent) -> CheckKind:
    return {
        Intent.URL: CheckKind.URL,
        Intent.DOMAIN: CheckKind.DOMAIN,
        Intent.EMAIL: CheckKind.EMAIL,
        Intent.MESSAGE: CheckKind.MESSAGE,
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
