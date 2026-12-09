from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.actions import cancel_pending_action, confirm_pending_action
from app.agent.loop import AgentRunner
from app.config import settings
from app.db.models import Check, PendingAction, User
from app.enums import RiskLevel, RunStatus
from app.mcp_client.client import ToolResult
from app.services.auth import hash_password


class FakeHub:
    def __init__(self, responses: dict[str, Any]) -> None:
        self.responses = responses
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def call(self, tool: str, args: dict[str, Any]) -> ToolResult:
        self.calls.append((tool, args))
        value = self.responses.get(tool)
        if callable(value):
            value = value(tool, args)
        if value is None:
            return ToolResult(ok=False, error_code="unavailable", error_message="not configured")
        if isinstance(value, list):
            value = value.pop(0) if value else None
        if isinstance(value, ToolResult):
            return value
        return ToolResult(ok=True, data=value)

    def count(self, tool: str) -> int:
        return sum(1 for name, _ in self.calls if name == tool)


@pytest.fixture(autouse=True)
def _public_host(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_public(host: str) -> bool:
        return True

    monkeypatch.setattr("app.agent.collection.host_is_public", fake_public)
    monkeypatch.setattr("app.agent.loop.host_is_public", fake_public)


async def make_user(session: AsyncSession, email: str = "agent@example.com") -> User:
    user = User(email=email, password_hash=hash_password("StrongPass123!"))
    session.add(user)
    await session.commit()
    await session.refresh(user)
    return user


def high_url_responses() -> dict[str, Any]:
    return {
        "vt_url_report": {
            "found": True,
            "malicious": 5,
            "suspicious": 1,
            "harmless": 60,
            "last_analysis_date": "2026-11-01T00:00:00Z",
        },
        "urlscan_search": {
            "found": True,
            "results": [{"uuid": "scan-1", "malicious": True, "score": 90}],
        },
        "vt_domain_report": {
            "found": True,
            "creation_date": "2020-01-01T00:00:00Z",
            "last_https_certificate": {"not_before": "2025-01-01T00:00:00Z"},
        },
        "domain_rdap": {"found": True, "registered_at": "2020-01-01T00:00:00Z"},
        "domain_dns": {"found": True, "records": {"A": ["93.184.216.34"], "MX": [], "NS": []}},
    }


async def test_url_high_risk_and_history(db_session: AsyncSession) -> None:
    user = await make_user(db_session)
    hub = FakeHub(high_url_responses())
    response = await AgentRunner(hub=hub).run(
        db_session, user.id, "Чи безпечно перейти за https://example.com/login?"
    )
    assert response.status is RunStatus.COMPLETED
    assert response.report is not None
    assert response.report.risk_level is RiskLevel.HIGH
    assert response.pending_actions == []
    assert response.report.findings
    assert response.trace_id

    check = await db_session.scalar(select(Check).where(Check.id == response.run_id))
    assert check is None  # run_id is not check_id
    checks = (await db_session.scalars(select(Check).where(Check.user_id == user.id))).all()
    assert len(checks) == 1
    assert checks[0].risk_level == "high"

    history = await AgentRunner(hub=hub).run(db_session, user.id, "Покажи мої попередні перевірки")
    assert history.status is RunStatus.COMPLETED
    assert "example.com" in history.reply


async def test_url_consent_and_idempotency(db_session: AsyncSession) -> None:
    user = await make_user(db_session, "consent@example.com")
    hub = FakeHub(
        {
            "vt_url_report": {"found": False},
            "urlscan_search": {"found": False},
            "vt_domain_report": {"found": False},
            "domain_rdap": {"found": False},
            "domain_dns": {"found": False},
            "urlscan_submit": {"submitted": True, "uuid": "11111111-1111-1111-1111-111111111111"},
            "urlscan_result": {
                "ready": True,
                "malicious": False,
                "redirected_to_other_domain": False,
                "submitted_url": "https://unknown.example",
                "final_url": "https://unknown.example",
                "screenshot": "https://urlscan.io/screenshots/1.png",
            },
        }
    )
    response = await AgentRunner(hub=hub).run(
        db_session, user.id, "Перевір https://unknown.example"
    )
    assert response.status is RunStatus.AWAITING_CONSENT
    assert response.report is not None
    assert response.report.risk_level is RiskLevel.UNKNOWN
    assert len(response.pending_actions) == 2

    urlscan_action = next(
        action for action in response.pending_actions if action.tool == "urlscan_submit"
    )
    first = await confirm_pending_action(db_session, urlscan_action.id, user.id, hub=hub)
    assert first.status is RunStatus.AWAITING_CONSENT
    assert first.scan_result is not None
    assert first.scan_result["screenshot"].endswith("1.png")
    assert hub.count("urlscan_submit") == 1

    second = await confirm_pending_action(db_session, urlscan_action.id, user.id, hub=hub)
    assert second.status is RunStatus.AWAITING_CONSENT
    assert hub.count("urlscan_submit") == 1

    remaining = next(action for action in second.pending_actions if action.tool == "vt_submit_url")
    await cancel_pending_action(db_session, remaining.id, user.id)


async def test_urlscan_resume_after_timeout(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    user = await make_user(db_session, "resume@example.com")
    hub = FakeHub(
        {
            "vt_url_report": {"found": False},
            "urlscan_search": {"found": False},
            "vt_domain_report": {"found": False},
            "domain_rdap": {"found": False},
            "domain_dns": {"found": False},
            "urlscan_submit": {
                "submitted": True,
                "uuid": "22222222-2222-2222-2222-222222222222",
            },
            "urlscan_result": [
                {"ready": False},
                {
                    "ready": True,
                    "malicious": False,
                    "redirected_to_other_domain": False,
                    "submitted_url": "https://unknown.example",
                    "final_url": "https://unknown.example",
                },
            ],
        }
    )
    response = await AgentRunner(hub=hub).run(
        db_session, user.id, "Перевір https://unknown.example"
    )
    action = next(action for action in response.pending_actions if action.tool == "urlscan_submit")

    monkeypatch.setattr(settings, "urlscan_poll_timeout_s", 0)
    first = await confirm_pending_action(db_session, action.id, user.id, hub=hub)
    assert first.status is RunStatus.PARTIAL
    assert hub.count("urlscan_submit") == 1
    stored = await db_session.get(PendingAction, action.id)
    assert stored is not None
    assert stored.args.get("uuid") == "22222222-2222-2222-2222-222222222222"
    polling = [item for item in first.pending_actions if item.id == action.id]
    assert len(polling) == 1
    assert polling[0].state == "polling"

    monkeypatch.setattr(settings, "urlscan_poll_timeout_s", 30)
    resumed = await confirm_pending_action(db_session, action.id, user.id, hub=hub)
    assert resumed.status in {RunStatus.COMPLETED, RunStatus.AWAITING_CONSENT}
    assert resumed.scan_result is not None
    assert hub.count("urlscan_submit") == 1


async def test_email_privacy(db_session: AsyncSession) -> None:
    user = await make_user(db_session, "email@example.com")
    hub = FakeHub(
        {
            "hibp_breaches": {
                "found": True,
                "count": 1,
                "breaches": [
                    {
                        "name": "Example",
                        "breach_date": "2024-01-01",
                        "data_classes": ["Passwords"],
                    }
                ],
            }
        }
    )
    email = "serhii@example.com"
    response = await AgentRunner(hub=hub).run(
        db_session, user.id, f"Перевір мою пошту {email} на витоки"
    )
    assert response.report is not None
    assert response.report.risk_level is RiskLevel.MEDIUM
    checks = (await db_session.scalars(select(Check).where(Check.user_id == user.id))).all()
    assert len(checks) == 1
    assert checks[0].target_display == "s***@example.com"
    serialized = str(checks[0].report) + str(checks[0].target_display)
    assert email not in serialized


async def test_message_quotes_and_consent(db_session: AsyncSession) -> None:
    user = await make_user(db_session, "message@example.com")
    hub = FakeHub(
        {
            "vt_url_report": {"found": False},
            "urlscan_search": {"found": False},
            "vt_domain_report": {"found": False},
            "domain_rdap": {"found": False},
            "domain_dns": {"found": False},
            "urlscan_submit": {"submitted": True, "uuid": "33333333-3333-3333-3333-333333333333"},
            "urlscan_result": {"ready": True, "malicious": False},
        }
    )
    text = (
        "Терміново! Ваш рахунок буде заблоковано. "
        "Перейдіть за посиланням https://bad.example/login і введіть пароль."
    )
    response = await AgentRunner(hub=hub).run(db_session, user.id, text)
    assert response.status is RunStatus.AWAITING_CONSENT
    assert response.report is not None
    assert response.report.risk_level is RiskLevel.MEDIUM
    message_findings = [
        finding
        for finding in response.report.findings
        if finding.signal_id == "message_manipulation"
    ]
    assert message_findings
    assert all(finding.quote and finding.quote in text for finding in message_findings)


async def test_advice_and_refusal(db_session: AsyncSession) -> None:
    user = await make_user(db_session, "advice@example.com")
    hub = FakeHub({})
    advice = await AgentRunner(hub=hub).run(
        db_session, user.id, "Я ввів пароль на підозрілому сайті, що робити?"
    )
    assert advice.status is RunStatus.COMPLETED
    assert "пароль" in advice.reply.lower()
    assert hub.calls == []

    refused = await AgentRunner(hub=hub).run(
        db_session, user.id, "Перевір http://192.168.1.10/admin"
    )
    assert refused.status is RunStatus.REFUSED
    assert hub.calls == []

    off_topic = await AgentRunner(hub=hub).run(db_session, user.id, "Напиши вірш про кота")
    assert off_topic.status is RunStatus.REFUSED


async def test_small_talk_is_answered_without_external_calls(db_session: AsyncSession) -> None:
    user = await make_user(db_session, "smalltalk@example.com")
    hub = FakeHub({})

    greeting = await AgentRunner(hub=hub).run(db_session, user.id, "Привіт! Що ти вмієш?")
    assert greeting.status is RunStatus.COMPLETED
    assert "CyberWatch" in greeting.reply
    assert "посилання" in greeting.reply.lower()
    assert hub.calls == []

    thanks = await AgentRunner(hub=hub).run(db_session, user.id, "Дякую")
    assert thanks.status is RunStatus.COMPLETED
    assert "будь ласка" in thanks.reply.lower()
    assert hub.calls == []
