from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.config import settings
from app.db.models import EngagementRun, User
from app.engagement.ledger import AuditLedger, RequestBudget
from app.engagement.roe import DEFAULT_SECRET_ENV
from app.engagement.scope import PUBLIC_IP
from app.engagement.tools import GuardedHttp
from app.enums import UserRole


def roe_payload(**overrides: Any) -> dict[str, Any]:
    now = datetime.now(UTC)
    payload: dict[str, Any] = {
        "engagement_id": "CW-API-001",
        "operator": "Tester",
        "authorized_by": "CTO",
        "issued_at": (now - timedelta(hours=1)).isoformat(),
        "expires_at": (now + timedelta(days=1)).isoformat(),
        "mode": "lab",
        "targets": [PUBLIC_IP],
        "limits": {"max_requests": 10, "requests_per_second": 1000},
    }
    payload.update(overrides)
    return payload


def handler(request: httpx.Request) -> httpx.Response:
    if request.url.path == "/robots.txt":
        return httpx.Response(200, content=b"User-agent: *\n")
    if request.url.path == "/.well-known/security.txt":
        return httpx.Response(404)
    return httpx.Response(
        200,
        headers={"Server": "nginx/1.25", "Set-Cookie": "sid=1"},
        content=b"ok",
    )


async def register(client: httpx.AsyncClient, email: str) -> dict[str, str]:
    response = await client.post(
        "/auth/register", json={"email": email, "password": "StrongPass123!"}
    )
    assert response.status_code == 201, response.text
    token = response.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


async def operator(
    client: httpx.AsyncClient,
    factory: async_sessionmaker[AsyncSession],
    email: str,
) -> dict[str, str]:
    headers = await register(client, email)
    async with factory() as session:
        user = await session.scalar(select(User).where(User.email == email))
        assert user is not None
        user.role = UserRole.LAB_OPERATOR.value
        await session.commit()
    return headers


async def run_count(factory: async_sessionmaker[AsyncSession]) -> int:
    async with factory() as session:
        return len((await session.scalars(select(EngagementRun))).all())


def patch_http(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_make_http(roe: Any, ledger: AuditLedger) -> GuardedHttp:
        budget = RequestBudget(10, 1000)
        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        return GuardedHttp(roe.scope(), budget, ledger, client=client)

    monkeypatch.setattr("app.api.engagement._make_http", fake_make_http)


async def test_engagement_disabled_by_default(
    api_client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings, "engagement_enabled", False)
    headers = await register(api_client, "eng-disabled@example.com")
    response = await api_client.post(
        "/engagement/run",
        headers=headers,
        json={"roe": roe_payload(), "url": f"https://{PUBLIC_IP}/", "confirmed": True},
    )
    assert response.status_code == 404


async def test_status_reports_enforced_allowlist(api_client: httpx.AsyncClient) -> None:
    response = await api_client.get("/engagement/status")
    assert response.status_code == 200
    body = response.json()
    assert body["allowlist_enforced"] is True
    assert body["signature_required_for_live"] is True


async def test_regular_user_is_forbidden(
    api_client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings, "engagement_enabled", True)
    monkeypatch.setattr(settings, "engagement_require_operator_role", True)
    headers = await register(api_client, "eng-user@example.com")
    response = await api_client.post(
        "/engagement/run",
        headers=headers,
        json={"roe": roe_payload(), "url": f"https://{PUBLIC_IP}/", "confirmed": True},
    )
    assert response.status_code == 403


async def test_confirmation_is_required(
    api_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "engagement_enabled", True)
    headers = await operator(api_client, session_factory, "eng-noconfirm@example.com")
    response = await api_client.post(
        "/engagement/run",
        headers=headers,
        json={"roe": roe_payload(), "url": f"https://{PUBLIC_IP}/", "confirmed": False},
    )
    assert response.status_code == 428
    assert await run_count(session_factory) == 0


async def test_out_of_scope_target_is_refused(
    api_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "engagement_enabled", True)
    patch_http(monkeypatch)
    headers = await operator(api_client, session_factory, "eng-scope@example.com")
    response = await api_client.post(
        "/engagement/run",
        headers=headers,
        json={"roe": roe_payload(), "url": "https://example.com/", "confirmed": True},
    )
    assert response.status_code == 403
    assert "outside the engagement scope" in response.json()["detail"]
    assert await run_count(session_factory) == 0


async def test_live_without_server_secret_is_unavailable(
    api_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "engagement_enabled", True)
    monkeypatch.delenv(DEFAULT_SECRET_ENV, raising=False)
    headers = await operator(api_client, session_factory, "eng-live@example.com")
    response = await api_client.post(
        "/engagement/run",
        headers=headers,
        json={
            "roe": roe_payload(mode="live"),
            "url": f"https://{PUBLIC_IP}/",
            "confirmed": True,
        },
    )
    assert response.status_code == 503


async def test_invalid_roe_is_rejected(
    api_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "engagement_enabled", True)
    headers = await operator(api_client, session_factory, "eng-badroe@example.com")
    response = await api_client.post(
        "/engagement/run",
        headers=headers,
        json={
            "roe": roe_payload(targets=[]),
            "url": f"https://{PUBLIC_IP}/",
            "confirmed": True,
        },
    )
    assert response.status_code == 422


async def test_lab_roe_is_rejected_in_production(
    api_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "engagement_enabled", True)
    monkeypatch.setattr(settings, "environment", "production")
    headers = await operator(api_client, session_factory, "eng-prod@example.com")
    response = await api_client.post(
        "/engagement/run",
        headers=headers,
        json={"roe": roe_payload(), "url": f"https://{PUBLIC_IP}/", "confirmed": True},
    )
    assert response.status_code == 403
    assert "signed live RoE" in response.json()["detail"]


async def test_local_target_with_port_is_allowed(
    api_client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings, "engagement_enabled", True)
    monkeypatch.setattr(settings, "allow_local_targets", True)
    monkeypatch.setattr(settings, "engagement_ledger_dir", "")
    patch_http(monkeypatch)
    headers = await register(api_client, "eng-local@example.com")
    response = await api_client.post(
        "/engagement/run",
        headers=headers,
        json={
            "roe": roe_payload(targets=["localhost:5173"]),
            "url": "http://localhost:5173/",
            "confirmed": True,
        },
    )
    assert response.status_code == 200, response.text
    assert response.json()["report"]["target"] == "http://localhost:5173/"


async def test_chat_requires_auth(api_client: httpx.AsyncClient) -> None:
    response = await api_client.post("/engagement/chat", json={"message": "Що робити?"})
    assert response.status_code == 401


async def test_chat_without_report_explains_next_step(
    api_client: httpx.AsyncClient,
) -> None:
    headers = await register(api_client, "eng-chat-empty@example.com")
    response = await api_client.post(
        "/engagement/chat",
        headers=headers,
        json={"message": "Що робити?"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["source"] == "template"
    assert "запустіть" in body["reply"].lower()


async def test_chat_with_report_uses_its_findings(
    api_client: httpx.AsyncClient,
) -> None:
    headers = await register(api_client, "eng-chat-report@example.com")
    report = {
        "engagement_id": "CW-CHAT-001",
        "mode": "lab",
        "target": "https://example.com/",
        "final_url": "https://example.com/",
        "base_status": 200,
        "requests_used": 3,
        "requests_limit": 20,
        "risk_level": "medium",
        "findings": [
            {
                "id": "F-001",
                "check_id": "hsts",
                "severity": "medium",
                "title": "HSTS",
                "fix": "Увімкніть Strict-Transport-Security.",
                "details": "Заголовок відсутній.",
            }
        ],
        "probes": [],
        "ledger_records": 1,
        "ledger_head": "abc",
        "limitations": "posture only",
    }
    response = await api_client.post(
        "/engagement/chat",
        headers=headers,
        json={"message": "Що виправити першим?", "report": report},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["source"] == "template"
    assert "HSTS" in body["reply"]
    assert "Strict-Transport-Security" in body["reply"]


async def test_chat_with_zap_style_report_uses_alerts(
    api_client: httpx.AsyncClient,
) -> None:
    headers = await register(api_client, "eng-chat-zap@example.com")
    report = {
        "target": "https://example.com/",
        "risk_level": "high",
        "mode": "zap",
        "alerts": [
            {
                "name": "SQL Injection",
                "risk": "High",
                "solution": "Use parameterized queries.",
                "description": "The parameter is vulnerable.",
            }
        ],
        "limitations": "ZAP active scan.",
    }
    response = await api_client.post(
        "/engagement/chat",
        headers=headers,
        json={"message": "Що виправити першим?", "report": report},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["source"] == "template"
    assert "SQL Injection" in body["reply"]
    assert "parameterized queries" in body["reply"]


async def test_chat_uses_model_with_session_id(
    api_client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from types import SimpleNamespace

    from app.api import engagement as engagement_api

    captured: dict[str, Any] = {}

    async def fake_engagement_chat(
        question: str,
        context: dict[str, Any],
        history: list[dict[str, Any]],
        *,
        session_id: str | None = None,
    ) -> Any:
        captured.update(question=question, context=context, history=history, session_id=session_id)
        return SimpleNamespace(content="Я допомагаю аналізувати безпеку сайту.")

    monkeypatch.setattr(engagement_api.model_client, "engagement_chat", fake_engagement_chat)
    headers = await register(api_client, "eng-chat-model@example.com")
    report = {
        "mode": "lab",
        "target": "https://example.com/",
        "risk_level": "medium",
        "findings": [
            {
                "id": "F-001",
                "severity": "medium",
                "title": "HSTS",
                "fix": "Увімкніть Strict-Transport-Security.",
            }
        ],
    }
    response = await api_client.post(
        "/engagement/chat",
        headers=headers,
        json={"message": "шо ти робиш", "report": report},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["source"] == "model"
    assert body["reply"] == "Я допомагаю аналізувати безпеку сайту."
    assert captured["question"] == "шо ти робиш"
    assert captured["context"]["target"] == "https://example.com/"
    assert captured["session_id"] is not None
    assert captured["session_id"].startswith("engagement-")


async def test_chat_remembers_previous_answers_and_restores_history(
    api_client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from types import SimpleNamespace

    from app.api import engagement as engagement_api

    calls: list[dict[str, Any]] = []

    async def fake_engagement_chat(
        question: str,
        context: dict[str, Any],
        history: list[dict[str, Any]],
        *,
        session_id: str | None = None,
    ) -> Any:
        calls.append({"question": question, "history": [dict(item) for item in history]})
        return SimpleNamespace(content=f"Відповідь на: {question}")

    monkeypatch.setattr(engagement_api.model_client, "engagement_chat", fake_engagement_chat)
    headers = await register(api_client, "eng-chat-memory@example.com")
    report = {
        "mode": "lab",
        "engagement_id": "CW-CHAT-MEM",
        "target": "https://example.com/",
        "risk_level": "medium",
        "findings": [
            {
                "id": "F-001",
                "severity": "medium",
                "title": "HSTS",
                "fix": "Увімкніть Strict-Transport-Security.",
            }
        ],
    }
    key = "engagement:11111111-1111-1111-1111-111111111111"

    first = await api_client.post(
        "/engagement/chat",
        headers=headers,
        json={"message": "Що виправити першим?", "report": report, "context_key": key},
    )
    assert first.status_code == 200
    assert first.json()["source"] == "model"
    assert first.json()["context_key"] == key
    assert calls[0]["history"] == []

    # Even with empty client history, the server feeds the previous answer back to the model.
    second = await api_client.post(
        "/engagement/chat",
        headers=headers,
        json={
            "message": "А що ти казав про HSTS?",
            "report": report,
            "history": [],
            "context_key": key,
        },
    )
    assert second.status_code == 200
    assert calls[1]["history"] == [
        {"role": "user", "content": "Що виправити першим?"},
        {"role": "assistant", "content": "Відповідь на: Що виправити першим?"},
    ]

    history = await api_client.get(f"/engagement/chat/history?context_key={key}", headers=headers)
    assert history.status_code == 200
    messages = history.json()["messages"]
    assert [item["role"] for item in messages] == ["user", "assistant", "user", "assistant"]
    assert messages[1]["content"] == "Відповідь на: Що виправити першим?"
    assert messages[3]["content"] == "Відповідь на: А що ти казав про HSTS?"

    latest = await api_client.get("/engagement/chat/history", headers=headers)
    assert latest.json()["context_key"] == key
    assert latest.json()["messages"] == messages

    # A different user cannot read this chat, even with the same context key.
    stranger = await register(api_client, "eng-chat-memory-stranger@example.com")
    other = await api_client.get(f"/engagement/chat/history?context_key={key}", headers=stranger)
    assert other.status_code == 200
    assert other.json()["messages"] == []


async def test_full_run_persists_and_is_listed(
    api_client: httpx.AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "engagement_enabled", True)
    monkeypatch.setattr(settings, "engagement_ledger_dir", "")
    patch_http(monkeypatch)
    headers = await operator(api_client, session_factory, "eng-ok@example.com")

    response = await api_client.post(
        "/engagement/run",
        headers=headers,
        json={"roe": roe_payload(), "url": f"https://{PUBLIC_IP}/", "confirmed": True},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "completed"
    assert body["report"]["requests_used"] == 3
    assert body["report"]["risk_level"] == "medium"
    run_id = body["run_id"]

    listed = await api_client.get("/engagement/runs", headers=headers)
    assert listed.status_code == 200
    assert len(listed.json()) == 1
    assert listed.json()[0]["engagement_id"] == "CW-API-001"
    assert listed.json()[0]["ledger_head"]

    detail = await api_client.get(f"/engagement/runs/{run_id}", headers=headers)
    assert detail.status_code == 200
    assert detail.json()["report"]["target"] == f"https://{PUBLIC_IP}/"

    deleted = await api_client.delete(f"/engagement/runs/{run_id}", headers=headers)
    assert deleted.status_code == 204
