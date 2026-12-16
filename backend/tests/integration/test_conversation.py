from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.intent import detect_intent
from app.agent.loop import AgentRunner
from app.agent.model import ModelTurn
from app.db.models import LabScan
from app.enums import Intent, RunStatus
from tests.integration.test_agent import (  # noqa: F401
    FakeHub,
    _public_host,
    high_url_responses,
    make_user,
)
from tests.integration.test_agent_model import FakeModel, turn

URL_CHECK = "Чи безпечно перейти за https://example.com/login?"


class TalkingModel(FakeModel):
    def __init__(self) -> None:
        super().__init__([turn(content="Готово")])
        self.follow_up_context: dict[str, Any] | None = None
        self.lab_context: dict[str, Any] | None = None

    async def follow_up(
        self, question: str, context: dict[str, Any], history: list[Any], **_: Any
    ) -> ModelTurn | None:
        self.follow_up_context = context
        return turn(content=f"Ризик {context['risk_level']}: бо так показали джерела.")

    async def lab_explain(
        self, question: str, context: dict[str, Any], **_: Any
    ) -> ModelTurn | None:
        self.lab_context = context
        return turn(content="Найважливіше — виправте SQL injection.")


class SilentModel(FakeModel):
    """A model that is configured but cannot answer: the code must fall back to a template."""

    async def chat(self, *args: Any, **kwargs: Any) -> ModelTurn | None:
        return None

    async def follow_up(self, *args: Any, **kwargs: Any) -> ModelTurn | None:
        return None

    async def lab_explain(self, *args: Any, **kwargs: Any) -> ModelTurn | None:
        return None

    async def engagement_chat(self, *args: Any, **kwargs: Any) -> ModelTurn | None:
        return None


@pytest.mark.parametrize(
    ("message", "intent"),
    [
        ("А чому ти так вирішив?", Intent.FOLLOW_UP),
        ("Поясни простіше, я не технар", Intent.FOLLOW_UP),
        ("А що робити?", Intent.FOLLOW_UP),
        ("Що таке SQL injection і як від неї захиститись?", Intent.ADVICE),
        ("Поясни, що таке XSS", Intent.ADVICE),
        ("Що таке VPN і чи потрібен він?", Intent.ADVICE),
        ("що робити, якщо зламали пошту", Intent.ADVICE),
        ("Поясни результати мого останнього скану вразливостей", Intent.LAB_REPORT),
        ("Що знайшов ZAP?", Intent.LAB_REPORT),
        ("Чому цей сайт https://x.com небезпечний?", Intent.URL),
    ],
)
def test_conversation_routing(message: str, intent: Intent) -> None:
    assert detect_intent(message) is intent


async def test_follow_up_is_answered_from_the_previous_report(db_session: AsyncSession) -> None:
    user = await make_user(db_session, "talk-follow@example.com")
    model = TalkingModel()
    runner = AgentRunner(hub=FakeHub(high_url_responses()), model=model)
    first = await runner.run(db_session, user.id, URL_CHECK)

    second = await AgentRunner(hub=FakeHub({}), model=model).run(
        db_session, user.id, "А чому ти так вирішив?", first.conversation_id
    )

    assert second.status is RunStatus.COMPLETED
    assert second.reply.startswith("Ризик high")
    assert model.follow_up_context is not None
    assert model.follow_up_context["risk_level"] == "high"
    assert model.follow_up_context["target"] == "https://example.com/login"
    assert second.report is None


async def test_follow_up_without_model_uses_a_grounded_template(db_session: AsyncSession) -> None:
    user = await make_user(db_session, "talk-template@example.com")
    first = await AgentRunner(hub=FakeHub(high_url_responses()), model=SilentModel([])).run(
        db_session, user.id, URL_CHECK
    )

    second = await AgentRunner(hub=FakeHub({}), model=SilentModel([])).run(
        db_session, user.id, "Поясни простіше", first.conversation_id
    )

    assert second.status is RunStatus.COMPLETED
    assert "рівень ризику — високий" in second.reply
    assert "https://example.com/login" in second.reply


async def test_follow_up_in_a_new_chat_is_answered_as_advice(db_session: AsyncSession) -> None:
    user = await make_user(db_session, "talk-new@example.com")
    response = await AgentRunner(hub=FakeHub({}), model=SilentModel([])).run(
        db_session, user.id, "А якщо я вже ввів пароль?"
    )

    assert response.status is RunStatus.COMPLETED
    assert "лише з темами кібербезпеки" not in response.reply
    assert response.reply


async def test_security_question_is_not_refused(db_session: AsyncSession) -> None:
    user = await make_user(db_session, "talk-sqli@example.com")
    response = await AgentRunner(hub=FakeHub({}), model=SilentModel([])).run(
        db_session, user.id, "Що таке SQL injection і як від неї захиститись?"
    )

    assert response.status is RunStatus.COMPLETED
    assert "лише з темами кібербезпеки" not in response.reply


async def test_lab_report_without_scans_explains_how_to_get_one(db_session: AsyncSession) -> None:
    user = await make_user(db_session, "talk-noscan@example.com")
    response = await AgentRunner(hub=FakeHub({}), model=TalkingModel()).run(
        db_session, user.id, "Поясни результати мого останнього скану вразливостей"
    )

    assert response.status is RunStatus.COMPLETED
    assert "ще немає сканів" in response.reply


async def test_lab_report_explains_grouped_findings(db_session: AsyncSession) -> None:
    user = await make_user(db_session, "talk-scan@example.com")
    alerts = [
        {"plugin_id": "40018", "name": "SQL Injection", "risk": "High", "url": "http://t/rest?q=1"},
        *[
            {
                "plugin_id": "10038",
                "name": "CSP Header Not Set",
                "risk": "Medium",
                "url": f"http://t/{i}",
            }
            for i in range(40)
        ],
        {"plugin_id": "10109", "name": "Modern Web Application", "risk": "Informational"},
    ]
    db_session.add(
        LabScan(
            user_id=user.id,
            target_display="http://t/",
            target_hash="hash",
            risk_level="high",
            status="completed",
            report={"alerts": alerts},
        )
    )
    await db_session.commit()

    model = TalkingModel()
    with_model = await AgentRunner(hub=FakeHub({}), model=model).run(
        db_session, user.id, "Що знайшов ZAP?"
    )
    without_model = await AgentRunner(hub=FakeHub({}), model=SilentModel([])).run(
        db_session, user.id, "Що знайшов ZAP?"
    )

    assert with_model.reply == "Найважливіше — виправте SQL injection."
    assert model.lab_context is not None
    findings = model.lab_context["findings"]
    assert [item["name"] for item in findings] == ["SQL Injection", "CSP Header Not Set"]
    assert findings[1]["count"] == 40
    assert model.lab_context["informational_types"] == 1
    assert "[високий] SQL Injection" in without_model.reply
    assert "40 раз" in without_model.reply
