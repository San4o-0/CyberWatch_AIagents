from __future__ import annotations

import json
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.loop import AgentRunner
from app.agent.model import ModelToolCall, ModelTurn
from app.enums import RunStatus
from tests.integration.test_agent import (  # noqa: F401
    FakeHub,
    _public_host,
    high_url_responses,
    make_user,
)


def tool_call(call_id: str, name: str, **arguments: Any) -> ModelToolCall:
    return ModelToolCall(
        id=call_id,
        name=name,
        arguments=arguments,
        arguments_json=json.dumps(arguments),
    )


def turn(*calls: ModelToolCall, content: str | None = None, cost: float = 0.0001) -> ModelTurn:
    return ModelTurn(
        content=content,
        tool_calls=list(calls),
        tokens_in=100,
        tokens_out=20,
        cost_usd=cost,
    )


class FakeModel:
    def __init__(self, turns: list[ModelTurn], explanation: dict[str, Any] | None = None) -> None:
        self.turns = turns
        self.explanation = explanation
        self.chat_calls = 0

    @property
    def available(self) -> bool:
        return True

    async def chat(
        self,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
        response_format: dict[str, Any] | None = None,
    ) -> ModelTurn | None:
        self.chat_calls += 1
        return self.turns.pop(0) if self.turns else turn(content="Готово")

    async def explain(self, **_: Any) -> dict[str, Any] | None:
        return self.explanation

    async def advice(self, message: str, history: list[dict[str, Any]]) -> str | None:
        return "Порада від моделі"


def empty_url_responses() -> dict[str, Any]:
    return {
        "vt_url_report": {"found": False},
        "urlscan_search": {"found": False},
        "vt_domain_report": {"found": False},
        "domain_rdap": {"found": False},
        "domain_dns": {"found": False},
    }


async def test_model_message_keeps_consent_and_dedups_calls(db_session: AsyncSession) -> None:
    user = await make_user(db_session, "model-message@example.com")
    hub = FakeHub(empty_url_responses())
    model = FakeModel(
        [
            turn(
                tool_call("c1", "vt_url_report", url="HTTPS://BAD.example/login"),
                tool_call("c2", "urlscan_search", query="domain:bad.example"),
            ),
            turn(content="Перевірено"),
        ]
    )
    text = (
        "Терміново! Ваш рахунок буде заблоковано. "
        "Перейдіть за посиланням https://bad.example/login і введіть пароль."
    )
    response = await AgentRunner(hub=hub, model=model).run(db_session, user.id, text)

    assert response.status is RunStatus.AWAITING_CONSENT
    assert [action.tool for action in response.pending_actions] == ["urlscan_submit"]
    assert hub.count("vt_url_report") == 1
    assert hub.count("urlscan_search") == 1


async def test_model_cannot_call_side_effect_or_repeat(db_session: AsyncSession) -> None:
    user = await make_user(db_session, "model-guard@example.com")
    hub = FakeHub(high_url_responses())
    model = FakeModel(
        [
            turn(
                tool_call("c1", "vt_submit_url", url="https://example.com/login"),
                tool_call("c2", "hibp_breaches", email="a@example.com"),
                tool_call("c3", "vt_url_report", url="https://example.com/login"),
                tool_call("c4", "vt_url_report", url="https://EXAMPLE.com/login"),
            ),
            turn(content="Перевірено"),
        ]
    )
    response = await AgentRunner(hub=hub, model=model).run(
        db_session, user.id, "Чи безпечно перейти за https://example.com/login?"
    )

    assert response.report is not None
    assert hub.count("vt_submit_url") == 0
    assert hub.count("hibp_breaches") == 0
    assert hub.count("vt_url_report") == 1


async def test_model_tool_calls_are_traced(db_session: AsyncSession) -> None:
    from sqlalchemy import select

    from app.db.models import AgentRun

    user = await make_user(db_session, "model-trace@example.com")
    hub = FakeHub(high_url_responses())
    model = FakeModel([turn(tool_call("c1", "vt_domain_report", domain="www.example.com"))])
    response = await AgentRunner(hub=hub, model=model).run(
        db_session, user.id, "Чи безпечно перейти за https://example.com/login?"
    )

    run = await db_session.scalar(select(AgentRun).where(AgentRun.id == response.run_id))
    assert run is not None
    tool_steps = [step for step in run.steps if step.get("type") == "tool"]
    by_tool = {step["tool"]: step["by"] for step in tool_steps}
    assert by_tool["vt_domain_report"] == "model"
    assert by_tool["vt_url_report"] == "code"
    assert all("duration_ms" in step for step in tool_steps)
    assert any(step.get("type") == "model" for step in run.steps)
    assert hub.count("vt_domain_report") == 1
