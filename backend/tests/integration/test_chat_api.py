from __future__ import annotations

from typing import Any

import pytest
from httpx import AsyncClient

from app.mcp_client.client import ToolResult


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

    def count(self, tool: str) -> int:
        return sum(1 for name, _ in self.calls if name == tool)


@pytest.fixture(autouse=True)
def _public_host(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_public(host: str) -> bool:
        return True

    monkeypatch.setattr("app.agent.collection.host_is_public", fake_public)
    monkeypatch.setattr("app.agent.loop.host_is_public", fake_public)


async def register(client: AsyncClient, email: str) -> dict[str, Any]:
    response = await client.post(
        "/auth/register", json={"email": email, "password": "StrongPass123!"}
    )
    assert response.status_code == 201, response.text
    return response.json()


def headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


async def test_chat_url_and_history(
    api_client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    hub = FakeHub(
        {
            "vt_url_report": {
                "found": True,
                "malicious": 4,
                "suspicious": 0,
                "harmless": 60,
                "last_analysis_date": "2026-11-01T00:00:00Z",
            },
            "urlscan_search": {"found": True, "results": [{"malicious": True, "uuid": "1"}]},
            "vt_domain_report": {
                "found": True,
                "creation_date": "2020-01-01T00:00:00Z",
                "last_https_certificate": {"not_before": "2025-01-01T00:00:00Z"},
            },
            "domain_rdap": {"found": True, "registered_at": "2020-01-01T00:00:00Z"},
            "domain_dns": {"found": True, "records": {"A": ["93.184.216.34"]}},
        }
    )
    monkeypatch.setattr("app.agent.loop.mcp_hub", hub)
    account = await register(api_client, "chat@example.com")
    auth = headers(account["access_token"])

    response = await api_client.post(
        "/chat",
        headers=auth,
        json={"message": "Чи безпечний https://example.com/login?"},
    )
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["status"] == "completed"
    assert payload["report"]["risk_level"] == "high"
    assert payload["conversation_id"]

    history = await api_client.get("/checks", headers=auth)
    assert history.status_code == 200
    assert len(history.json()) == 1
    check_id = history.json()[0]["id"]

    detail = await api_client.get(f"/checks/{check_id}", headers=auth)
    assert detail.status_code == 200
    assert detail.json()["report"]["risk_level"] == "high"

    second = await api_client.post(
        "/chat",
        headers=auth,
        json={
            "message": "А що ще?",
            "conversation_id": payload["conversation_id"],
        },
    )
    assert second.status_code == 200
    assert second.json()["conversation_id"] == payload["conversation_id"]


async def test_consent_flow_over_api(
    api_client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    hub = FakeHub(
        {
            "vt_url_report": {"found": False},
            "urlscan_search": {"found": False},
            "vt_domain_report": {"found": False},
            "domain_rdap": {"found": False},
            "domain_dns": {"found": False},
            "urlscan_submit": {
                "submitted": True,
                "uuid": "11111111-1111-1111-1111-111111111111",
            },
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
    monkeypatch.setattr("app.agent.loop.mcp_hub", hub)
    monkeypatch.setattr("app.agent.actions.mcp_hub", hub)
    account = await register(api_client, "consent-api@example.com")
    auth = headers(account["access_token"])

    response = await api_client.post(
        "/chat",
        headers=auth,
        json={"message": "Перевір https://unknown.example"},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "awaiting_consent"
    assert len(payload["pending_actions"]) == 2
    urlscan_action = next(
        action for action in payload["pending_actions"] if action["tool"] == "urlscan_submit"
    )

    confirmed = await api_client.post(f"/actions/{urlscan_action['id']}/confirm", headers=auth)
    assert confirmed.status_code == 200, confirmed.text
    assert confirmed.json()["scan_result"]["screenshot"].endswith("1.png")
    assert hub.count("urlscan_submit") == 1

    repeated = await api_client.post(f"/actions/{urlscan_action['id']}/confirm", headers=auth)
    assert repeated.status_code == 200
    assert hub.count("urlscan_submit") == 1

    remaining = next(
        action for action in repeated.json()["pending_actions"] if action["tool"] == "vt_submit_url"
    )
    cancelled = await api_client.post(f"/actions/{remaining['id']}/cancel", headers=auth)
    assert cancelled.status_code == 204


async def test_internal_url_is_refused_over_api(
    api_client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    hub = FakeHub({})
    monkeypatch.setattr("app.agent.loop.mcp_hub", hub)
    account = await register(api_client, "refuse@example.com")
    auth = headers(account["access_token"])
    response = await api_client.post(
        "/chat",
        headers=auth,
        json={"message": "Перевір http://127.0.0.1/admin"},
    )
    assert response.status_code == 200
    assert response.json()["status"] == "refused"
    assert hub.calls == []
