from __future__ import annotations

import asyncio
import time
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.loop import AgentRunner
from app.agent.model import ModelTurn
from app.enums import RiskLevel, RunStatus
from tests.integration.test_agent import (  # noqa: F401
    FakeHub,
    _public_host,
    high_url_responses,
    make_user,
)
from tests.integration.test_agent_model import (
    FakeModel,
    explanation_result,
    limits,
    stored_run,
    tool_call,
    turn,
)

EXPLANATION = {
    "summary": "Виявлено серйозні ознаки загрози, не переходьте за посиланням.",
    "findings": [
        {"signal_id": "vt_url_reputation", "text": "5 рушіїв позначили URL шкідливим."},
        {"signal_id": "urlscan_verdict", "text": "URLScan позначив сканування шкідливим."},
    ],
    "recommendations": ["Не вводьте пароль на цій сторінці."],
    "limitations": "Сервіси не гарантують виявлення всіх загроз.",
}
URL_MESSAGE = "Чи безпечно перейти за https://example.com/login?"


class SlowExplainModel(FakeModel):
    async def explain(self, **kwargs: Any) -> ModelTurn | None:
        await asyncio.sleep(5)
        return await super().explain(**kwargs)


async def test_slow_tool_selection_keeps_the_explanation_reserve(
    db_session: AsyncSession,
) -> None:
    user = await make_user(db_session, "budget-tools@example.com")
    model = FakeModel([], EXPLANATION, delay_s=5)
    runner = AgentRunner(
        hub=FakeHub(high_url_responses()),
        model=model,
        limits=limits(model_budget_s=1.0, explain_reserve_s=0.7),
    )

    started = time.monotonic()
    response = await runner.run(db_session, user.id, URL_MESSAGE)
    elapsed = time.monotonic() - started

    assert elapsed < 2.5
    assert response.status is RunStatus.COMPLETED
    assert response.report is not None
    assert response.report.risk_level is RiskLevel.HIGH
    assert response.report.summary == EXPLANATION["summary"]
    run = await stored_run(db_session, response.run_id)
    assert {"type": "model_budget", "stage": "tools"} in run.steps
    assert explanation_result(run.steps) == "model"


async def test_slow_explanation_falls_back_to_template_without_budget_status(
    db_session: AsyncSession,
) -> None:
    user = await make_user(db_session, "budget-explain@example.com")
    model = SlowExplainModel([turn(content="Готово")], EXPLANATION)
    runner = AgentRunner(
        hub=FakeHub(high_url_responses()),
        model=model,
        limits=limits(model_budget_s=0.8, explain_reserve_s=0.5),
    )

    started = time.monotonic()
    response = await runner.run(db_session, user.id, URL_MESSAGE)
    elapsed = time.monotonic() - started

    assert elapsed < 2.5
    assert response.status is RunStatus.COMPLETED
    assert response.report is not None
    assert response.report.risk_level is RiskLevel.HIGH
    assert response.report.summary != EXPLANATION["summary"]
    run = await stored_run(db_session, response.run_id)
    assert {"type": "model_budget", "stage": "explain"} in run.steps
    assert explanation_result(run.steps) == "over_latency_budget"


async def test_no_extra_model_turn_after_every_tool_was_called(db_session: AsyncSession) -> None:
    user = await make_user(db_session, "budget-early-stop@example.com")
    model = FakeModel(
        [
            turn(
                tool_call("c1", "vt_domain_report", domain="example.com"),
                tool_call("c2", "domain_rdap", domain="example.com"),
                tool_call("c3", "domain_dns", domain="example.com"),
            ),
            turn(content="Готово"),
        ],
        EXPLANATION,
    )
    runner = AgentRunner(hub=FakeHub(high_url_responses()), model=model)

    response = await runner.run(db_session, user.id, "Чи можна довіряти домену example.com?")

    assert response.status is RunStatus.COMPLETED
    assert model.chat_calls == 1
    run = await stored_run(db_session, response.run_id)
    model_steps = [step for step in run.steps if step.get("type") == "model"]
    assert len(model_steps) == 1
    assert isinstance(model_steps[0]["duration_ms"], int)
