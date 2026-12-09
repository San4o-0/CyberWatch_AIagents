from __future__ import annotations

from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.collection import Collected
from app.agent.loop import AgentRunner
from app.agent.signals import username_signals
from app.db.models import Check, User
from app.enums import CheckKind, RiskLevel, RunStatus
from app.mcp_client.client import ToolResult
from app.services.auth import hash_password


def sample_accounts() -> dict[str, Any]:
    return {
        "found": True,
        "count": 2,
        "answered": 2,
        "unknown": 0,
        "source": "Maigret",
        "accounts": [
            {
                "site": "GitHub",
                "url": "https://github.com/soxoj",
                "tags": ["coding"],
                "rank": 10,
            },
            {
                "site": "Telegram",
                "url": "https://t.me/soxoj",
                "tags": ["messaging"],
                "rank": 20,
            },
        ],
    }


async def register(client: AsyncClient, email: str) -> str:
    response = await client.post(
        "/auth/register", json={"email": email, "password": "StrongPass123!"}
    )
    assert response.status_code == 201, response.text
    return response.json()["access_token"]


async def test_username_endpoint_returns_accounts(
    api_client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def fake_collect_username(username: str, caller: object) -> Collected:
        collected = Collected(
            kind=CheckKind.USERNAME,
            target_display=username,
            target_hash="hash",
        )
        collected.signals = username_signals(sample_accounts())
        collected.sources_answered = ["Maigret"]
        return collected

    monkeypatch.setattr("app.api.username.collect_username", fake_collect_username)
    token = await register(api_client, "username@example.com")
    response = await api_client.post(
        "/username/check",
        headers={"Authorization": f"Bearer {token}"},
        json={"username": "soxoj"},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["target_display"] == "soxoj"
    assert body["report"]["account_source"] == "Maigret"
    assert body["report"]["account_count"] == 2
    assert [item["site"] for item in body["report"]["accounts"]] == ["GitHub", "Telegram"]

    checks = (await db_session.scalars(select(Check))).all()
    assert len(checks) == 1
    assert checks[0].kind == "username"
    assert checks[0].target_display == "soxoj"


async def test_username_endpoint_rejects_invalid_username(api_client: AsyncClient) -> None:
    token = await register(api_client, "username-invalid@example.com")
    response = await api_client.post(
        "/username/check",
        headers={"Authorization": f"Bearer {token}"},
        json={"username": "bad name!"},
    )
    assert response.status_code == 422


class FakeHub:
    def __init__(self, responses: dict[str, Any]) -> None:
        self.responses = responses
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def call(self, tool: str, args: dict[str, Any]) -> ToolResult:
        self.calls.append((tool, args))
        value = self.responses.get(tool)
        if value is None:
            return ToolResult(ok=False, error_code="unavailable", error_message="not configured")
        return ToolResult(ok=True, data=value)


async def test_agent_username_check_reports_accounts(db_session: AsyncSession) -> None:
    user = User(
        email="username-agent@example.com",
        password_hash=hash_password("StrongPass123!"),
    )
    db_session.add(user)
    await db_session.commit()
    await db_session.refresh(user)

    hub = FakeHub({"username_search": sample_accounts()})
    response = await AgentRunner(hub=hub).run(db_session, user.id, "Перевір нікнейм soxoj")
    assert response.status is RunStatus.COMPLETED
    assert response.report is not None
    assert response.report.risk_level is RiskLevel.LOW
    assert response.report.account_count == 2
    assert [item.site for item in response.report.accounts] == ["GitHub", "Telegram"]
    assert response.report.account_source == "Maigret"
    assert sum(1 for tool, _ in hub.calls if tool == "username_search") == 1
