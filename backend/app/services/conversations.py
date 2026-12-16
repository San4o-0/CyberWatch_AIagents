"""One chat, many tools: every result shown in a conversation leaves a trace the agent can use.

Link checks, files, site audits and vulnerability scans live in different tables. For a
follow-up question («А чому?») the agent needs the newest of them in this chat, so each one
writes a service message with role ``context``. It is never sent to the model as a chat turn:
it either points at a stored check (which a later consent may update) or carries the
already masked summary of an audit or a scan.

Timestamps are set here, not by the database: SQLite keeps whole seconds, and the newest
context has to win even when two results land in the same second.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.analysis.masking import mask_emails_in_text
from app.db.models import ChatMessage, Check, Conversation
from app.schemas.audit import AuditReport
from app.schemas.lab import LabReport

CONTEXT_ROLE = "context"


class ConversationNotFoundError(Exception):
    pass


def _now() -> datetime:
    return datetime.now(UTC)


async def get_or_create_conversation(
    session: AsyncSession,
    user_id: uuid.UUID,
    conversation_id: uuid.UUID | None,
    title: str,
) -> Conversation:
    """The chat with this id, created on first use. The browser picks the id for a new chat,
    so a file or a scan can open it before any text message."""
    if conversation_id is not None:
        existing = await session.get(Conversation, conversation_id)
        if existing is not None:
            if existing.user_id != user_id:
                raise ConversationNotFoundError("Розмову не знайдено")
            return existing
    cleaned = " ".join(mask_emails_in_text(title).strip().split())[:80]
    conversation = Conversation(
        id=conversation_id or uuid.uuid4(),
        user_id=user_id,
        title=cleaned or "Нова розмова",
    )
    session.add(conversation)
    await session.flush()
    return conversation


def add_message(session: AsyncSession, conversation_id: uuid.UUID, role: str, content: str) -> None:
    session.add(
        ChatMessage(
            conversation_id=conversation_id,
            role=role,
            content=content,
            created_at=_now(),
        )
    )


def record_exchange(
    session: AsyncSession,
    conversation: Conversation,
    user_text: str | None,
    assistant_text: str,
) -> None:
    """A result that came from a button or a drop zone, written as an ordinary turn of the
    chat. ``user_text`` is None when the request itself was already a chat message."""
    if user_text:
        add_message(session, conversation.id, "user", mask_emails_in_text(user_text))
    add_message(session, conversation.id, "assistant", assistant_text)
    conversation.updated_at = _now()


def remember_check(session: AsyncSession, conversation_id: uuid.UUID, check_id: uuid.UUID) -> None:
    add_message(session, conversation_id, CONTEXT_ROLE, json.dumps({"check_id": str(check_id)}))


def remember_report(
    session: AsyncSession, conversation_id: uuid.UUID, context: dict[str, Any]
) -> None:
    add_message(session, conversation_id, CONTEXT_ROLE, json.dumps(context, ensure_ascii=False))


def check_context(check: Check) -> dict[str, Any]:
    """What the model may know about an earlier check: the stored, already masked report."""
    report = check.report or {}
    return {
        "kind": check.kind,
        "target": check.target_display,
        "risk_level": check.risk_level,
        "summary": report.get("summary"),
        "findings": [
            {"signal_id": item.get("signal_id"), "text": item.get("text")}
            for item in (report.get("findings") or [])[:8]
        ],
        "recommendations": (report.get("recommendations") or [])[:5],
        "limitations": report.get("limitations"),
        "sources": report.get("sources"),
    }


def audit_context(target: str, status: str, report: AuditReport) -> dict[str, Any]:
    """A passive site audit as follow-up data: the failed and warned checks, not every row."""
    problems = [check for check in report.checks if check.status in {"fail", "warn"}]
    return {
        "kind": "audit",
        "target": target,
        "status": status,
        "risk_level": report.risk_level.value,
        "summary": report.summary,
        "findings": [
            {"signal_id": check.id, "text": f"{check.title}: {check.details}"}
            for check in problems[:8]
        ],
        "recommendations": report.recommendations[:5],
        "limitations": report.limitations,
        "sources": report.sources,
    }


def lab_scan_context(target: str, status: str, report: LabReport) -> dict[str, Any]:
    """An active ZAP scan as follow-up data: grouped findings above «informational»."""
    actionable = [alert for alert in report.alerts if alert.risk.lower() != "informational"]
    findings = []
    for alert in actionable[:8]:
        text = f"[{alert.risk}] {alert.name} — {alert.count} раз(ів)."
        if alert.solution:
            text += f" Що зробити: {alert.solution}"
        findings.append({"signal_id": alert.plugin_id or alert.name, "text": text})
    return {
        "kind": "lab",
        "target": target,
        "status": status,
        "risk_level": report.risk_level.value,
        "summary": report.summary,
        "findings": findings,
        "recommendations": [alert.solution for alert in actionable[:5] if alert.solution],
        "limitations": report.limitations,
        "sources": report.sources,
    }


def engagement_context(target: str, status: str, report: dict[str, Any]) -> dict[str, Any]:
    """The owner's posture check (scope-bound read-only run) in the same follow-up shape."""
    findings = []
    recommendations = []
    for item in (report.get("findings") or [])[:8]:
        if not isinstance(item, dict):
            continue
        title = str(item.get("title") or item.get("id") or "знахідка")
        text = f"[{item.get('severity', 'info')}] {title}: {item.get('details') or ''}".strip()
        if item.get("fix"):
            text += f" Що зробити: {item['fix']}"
            recommendations.append(str(item["fix"]))
        findings.append(
            {"signal_id": str(item.get("id") or item.get("check_id") or title), "text": text}
        )
    return {
        "kind": "engagement",
        "target": target,
        "status": status,
        "risk_level": str(report.get("risk_level") or "unknown"),
        "summary": (
            f"Огляд сайту {target}: {len(findings)} знахідок, "
            f"{report.get('requests_used', '?')} read-only запитів."
        ),
        "findings": findings,
        "recommendations": recommendations[:5],
        "limitations": report.get("limitations"),
        "sources": ["engagement"],
    }


async def latest_context(
    session: AsyncSession, conversation_id: uuid.UUID, user_id: uuid.UUID
) -> dict[str, Any] | None:
    """The newest result in this chat, as data for a follow-up answer."""
    message = await session.scalar(
        select(ChatMessage)
        .where(ChatMessage.conversation_id == conversation_id, ChatMessage.role == CONTEXT_ROLE)
        .order_by(ChatMessage.created_at.desc())
        .limit(1)
    )
    if message is not None:
        try:
            stored = json.loads(message.content)
        except ValueError:
            stored = None
        if isinstance(stored, dict):
            check_id = stored.get("check_id")
            if not check_id:
                return stored
            check = await session.get(Check, uuid.UUID(str(check_id)))
            if check is not None and check.user_id == user_id:
                return check_context(check)
    # Chats from before context messages existed: their newest check is the context.
    check = await session.scalar(
        select(Check)
        .where(Check.user_id == user_id, Check.conversation_id == conversation_id)
        .order_by(Check.created_at.desc())
        .limit(1)
    )
    return check_context(check) if check is not None else None
