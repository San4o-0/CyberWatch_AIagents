"""One chat for every tool.

A dropped file, a site audit asked for in words and a vulnerability scan confirmed in the
chat all stay in that chat, so a follow-up question («А чому?») refers to the newest of
them. The active scan is never started by a text message: the chat only offers it.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.agent.loop import AgentRunner
from app.agent.model import ModelTurn
from app.config import settings
from app.db.models import LabScan
from app.enums import RiskLevel, RunStatus
from app.schemas.lab import LabAlert, LabReport, LabResponse
from tests.integration.test_agent import FakeHub, _public_host, make_user  # noqa: F401
from tests.integration.test_agent_model import FakeModel, turn
from tests.integration.test_audit import FakeHub as AuditHub
from tests.integration.test_audit import responses as audit_responses
from tests.integration.test_conversation import SilentModel, TalkingModel
from tests.integration.test_lab import FakeRunner, operator, register


@pytest.fixture(autouse=True)
def _audit_public_host(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_public(host: str) -> bool:
        return True

    monkeypatch.setattr("app.audit.runner.host_is_public", fake_public)


async def test_audit_from_the_chat_returns_the_report_and_keeps_it_for_follow_ups(
    db_session: AsyncSession,
) -> None:
    user = await make_user(db_session, "hub-audit@example.com")
    model = TalkingModel()
    first = await AgentRunner(hub=AuditHub(audit_responses()), model=model).run(
        db_session, user.id, "Зроби аудит https://example.com"
    )

    assert first.status in {RunStatus.COMPLETED, RunStatus.PARTIAL}
    assert first.report is None
    assert first.audit_report is not None
    assert first.audit_report.checks
    assert first.lab_offer is None

    second = await AgentRunner(hub=AuditHub({}), model=model).run(
        db_session, user.id, "А що робити?", first.conversation_id
    )

    assert second.status is RunStatus.COMPLETED
    assert model.follow_up_context is not None
    assert model.follow_up_context["kind"] == "audit"
    assert str(model.follow_up_context["target"]).startswith("https://example.com")
    assert model.follow_up_context["risk_level"] == first.audit_report.risk_level.value


async def test_active_scan_from_the_chat_only_offers_consent(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings, "lab_mode", True)
    monkeypatch.setattr(settings, "lab_require_operator_role", False)
    user = await make_user(db_session, "hub-offer@example.com")

    response = await AgentRunner(hub=FakeHub({}), model=SilentModel([])).run(
        db_session, user.id, "Проскануй http://juice-shop:3000 на вразливості"
    )

    assert response.status is RunStatus.AWAITING_CONSENT
    assert response.lab_offer is not None
    assert response.lab_offer.target == "http://juice-shop:3000"
    assert response.report is None
    assert await db_session.scalar(select(func.count()).select_from(LabScan)) == 0


async def test_active_scan_offer_is_refused_without_the_operator_role(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings, "lab_mode", True)
    monkeypatch.setattr(settings, "lab_require_operator_role", True)
    user = await make_user(db_session, "hub-student@example.com")

    response = await AgentRunner(hub=FakeHub({}), model=SilentModel([])).run(
        db_session, user.id, "Запусти повне сканування https://example.com"
    )

    assert response.status is RunStatus.REFUSED
    assert response.lab_offer is None
    assert "оператор лабораторії" in response.reply
    assert "аудит https://example.com" in response.reply


async def test_file_dropped_into_the_chat_can_be_followed_up(
    api_client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.api.files.mcp_hub", FakeHub({"vt_file_report": {"found": False}}))
    model = TalkingModel()
    monkeypatch.setattr("app.agent.loop.model_client", model)
    headers = {"Authorization": f"Bearer {await register(api_client, 'hub-file@example.com')}"}
    conversation = str(uuid.uuid4())

    checked = await api_client.post(
        "/files/check",
        headers=headers,
        json={
            "sha256": "b" * 64,
            "file_name": "Рахунок.pdf.exe",
            "size": 1024,
            "magic": "4d5a90000300000004000000ffff0000",
            "conversation_id": conversation,
        },
    )
    assert checked.status_code == 200, checked.text
    assert checked.json()["report"]["risk_level"] == "high"

    for question in ("А чому?", "що з цим файлом не так"):
        asked = await api_client.post(
            "/chat", headers=headers, json={"message": question, "conversation_id": conversation}
        )

        assert asked.status_code == 200, asked.text
        assert asked.json()["reply"].startswith("Ризик high")
        assert model.follow_up_context is not None
        assert model.follow_up_context["kind"] == "file"
        assert model.follow_up_context["target"] == "Рахунок.pdf.exe"


async def test_scan_confirmed_in_the_chat_is_remembered_there(
    api_client: AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class ReportingRunner(FakeRunner):
        async def run(self, session: AsyncSession, user_id: Any, target: str) -> LabResponse:
            report = LabReport(
                target=target,
                risk_level=RiskLevel.HIGH,
                summary="Знайдено SQL injection.",
                alerts=[
                    LabAlert(
                        plugin_id="40018",
                        name="SQL Injection",
                        risk="High",
                        solution="Use parameterized queries.",
                    )
                ],
                counts={"High": 1},
                total_alerts=1,
                limitations="lab",
            )
            return LabResponse(
                scan_id=None,
                status=RunStatus.COMPLETED,
                target_display=target,
                report=report,
                warnings=[],
                trace_id="trace",
            )

    captured: dict[str, Any] = {}

    class ExplainingModel(FakeModel):
        async def follow_up(
            self, question: str, context: dict[str, Any], history: list[Any], **_: Any
        ) -> ModelTurn | None:
            captured.update(context)
            return turn(content="Найважливіше — SQL injection.")

    monkeypatch.setattr(settings, "lab_mode", True)
    monkeypatch.setattr("app.api.lab.LabRunner", lambda: ReportingRunner())
    monkeypatch.setattr("app.agent.loop.model_client", ExplainingModel([]))
    headers = await operator(api_client, session_factory, "hub-scan@example.com")
    conversation = str(uuid.uuid4())

    scan = await api_client.post(
        "/lab/scan",
        headers=headers,
        json={
            "target": "http://juice-shop:3000",
            "confirmed": True,
            "conversation_id": conversation,
        },
    )
    assert scan.status_code == 200, scan.text

    asked = await api_client.post(
        "/chat",
        headers=headers,
        json={"message": "Що це означає?", "conversation_id": conversation},
    )

    assert asked.status_code == 200, asked.text
    assert asked.json()["reply"] == "Найважливіше — SQL injection."
    assert captured["kind"] == "lab"
    assert captured["target"] == "http://juice-shop:3000/"
    assert captured["findings"][0]["text"].startswith("[High] SQL Injection")


async def test_site_report_explains_the_newest_posture_check(db_session: AsyncSession) -> None:
    """A posture check from the site-owner page is explained by the main chat, so the page
    needs no chat of its own; a newer ZAP scan would win instead."""
    from datetime import UTC, datetime, timedelta

    from app.db.models import EngagementRun, LabScan

    user = await make_user(db_session, "hub-posture@example.com")
    earlier = datetime.now(UTC) - timedelta(hours=1)
    db_session.add(
        LabScan(
            user_id=user.id,
            target_display="http://t/",
            target_hash="h1",
            risk_level="high",
            status="completed",
            report={"alerts": [{"name": "SQL Injection", "risk": "High"}]},
            created_at=earlier,
        )
    )
    db_session.add(
        EngagementRun(
            user_id=user.id,
            engagement_id="CW-1",
            target_display="https://example.com/",
            target_hash="h2",
            mode="lab",
            risk_level="medium",
            status="completed",
            report={
                "risk_level": "medium",
                "requests_used": 3,
                "limitations": "posture only",
                "findings": [
                    {
                        "id": "F-001",
                        "check_id": "hsts",
                        "severity": "medium",
                        "title": "HSTS відсутній",
                        "details": "Заголовок Strict-Transport-Security не надсилається.",
                        "fix": "Увімкніть HSTS.",
                    }
                ],
            },
            ledger_head="abc",
            created_at=earlier + timedelta(minutes=30),
        )
    )
    await db_session.commit()

    captured: dict[str, Any] = {}

    class PostureModel(FakeModel):
        async def engagement_chat(
            self, question: str, context: dict[str, Any], history: list[Any], **_: Any
        ) -> ModelTurn | None:
            captured.update(context)
            return turn(content="Почніть з HSTS.")

    with_model = await AgentRunner(hub=FakeHub({}), model=PostureModel([])).run(
        db_session, user.id, "Поясни результати останнього огляду сайту"
    )
    without_model = await AgentRunner(hub=FakeHub({}), model=SilentModel([])).run(
        db_session, user.id, "Що знайшов огляд?"
    )

    assert with_model.reply == "Почніть з HSTS."
    assert captured["kind"] == "engagement"
    assert captured["findings"][0]["text"].startswith("[medium] HSTS відсутній")
    assert "Увімкніть HSTS." in without_model.reply


async def test_forwarded_message_keeps_the_quoted_email_masked(db_session: AsyncSession) -> None:
    """A bare address is an e-mail check; an address quoted in a forwarded message is not a
    link, and the stored title of that message check masks it."""
    user = await make_user(db_session, "hub-masked@example.com")
    runner = AgentRunner(hub=FakeHub({}), model=SilentModel([]))

    bare = await runner.run(db_session, user.id, "oleksandr.tkach@example.com")
    assert bare.report is not None
    # The e-mail path ran (the fake hub has no breach data, hence the warning), masked.
    assert bare.target_display == "o***@example.com"
    assert any("HIBP" in warning for warning in bare.warnings)

    forwarded = await AgentRunner(hub=FakeHub({}), model=SilentModel([])).run(
        db_session,
        user.id,
        "Терміново! Лист від ivan.petrenko@example.com: підтвердіть картку протягом 10 хвилин",
    )
    assert forwarded.report is not None
    assert forwarded.report.breach_source is None
    assert "ivan.petrenko" not in (forwarded.target_display or "")
    assert "i***@example.com" in (forwarded.target_display or "")
