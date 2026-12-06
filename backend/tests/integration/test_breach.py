from __future__ import annotations

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.collection import Collected
from app.agent.signals import hibp_signals
from app.db.models import Check
from app.enums import CheckKind


async def register(client: AsyncClient, email: str) -> str:
    response = await client.post(
        "/auth/register", json={"email": email, "password": "StrongPass123!"}
    )
    assert response.status_code == 201, response.text
    return response.json()["access_token"]


async def test_email_breach_endpoint_returns_structured_breaches(
    api_client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def fake_collect_email(email: str, caller: object) -> Collected:
        collected = Collected(
            kind=CheckKind.EMAIL,
            target_display="t***@example.com",
            target_hash="hash",
        )
        collected.signals = hibp_signals(
            {
                "found": True,
                "count": 2,
                "source": "XposedOrNot",
                "breaches": [
                    {
                        "name": "Example",
                        "breach_date": "2024-01-01",
                        "data_classes": ["Passwords", "Email addresses"],
                        "is_verified": True,
                        "pwn_count": 1000,
                    }
                ],
            }
        )
        collected.sources_answered = ["XposedOrNot"]
        return collected

    monkeypatch.setattr("app.api.breach.collect_email", fake_collect_email)
    token = await register(api_client, "breach@example.com")
    response = await api_client.post(
        "/breach/email",
        headers={"Authorization": f"Bearer {token}"},
        json={"email": "test@example.com"},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["target_display"] == "t***@example.com"
    assert body["report"]["breach_source"] == "XposedOrNot"
    assert body["report"]["breach_count"] == 2
    assert body["report"]["breaches"][0]["name"] == "Example"
    assert body["report"]["breaches"][0]["data_classes"] == [
        "Passwords",
        "Email addresses",
    ]
    assert "test@example.com" not in response.text

    checks = (await db_session.scalars(select(Check))).all()
    assert len(checks) == 1
    assert checks[0].kind == "email"
    assert checks[0].target_display == "t***@example.com"


async def test_email_breach_endpoint_rejects_invalid_email(api_client: AsyncClient) -> None:
    token = await register(api_client, "breach-invalid@example.com")
    response = await api_client.post(
        "/breach/email",
        headers={"Authorization": f"Bearer {token}"},
        json={"email": "not-an-email"},
    )
    assert response.status_code == 422
