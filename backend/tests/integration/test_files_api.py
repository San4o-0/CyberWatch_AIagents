from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient

from app.api import files as files_api
from tests.integration.test_agent import FakeHub

PE = "4d5a90000300000004000000ffff0000"
SHA = "b" * 64


async def login(client: AsyncClient, email: str = "files@example.com") -> dict[str, str]:
    response = await client.post(
        "/auth/register", json={"email": email, "password": "StrongPass123!"}
    )
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def use_hub(monkeypatch: pytest.MonkeyPatch, responses: dict[str, Any]) -> FakeHub:
    hub = FakeHub(responses)
    monkeypatch.setattr(files_api, "mcp_hub", hub)
    return hub


async def test_disguised_malware_is_high_and_saved(
    api_client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    hub = use_hub(
        monkeypatch,
        {"vt_file_report": {"found": True, "malicious": 9, "threat_label": "trojan.agent"}},
    )
    headers = await login(api_client)
    response = await api_client.post(
        "/files/check",
        json={"sha256": SHA.upper(), "file_name": "Рахунок.pdf.exe", "size": 1024, "magic": PE},
        headers=headers,
    )

    assert response.status_code == 200
    body = response.json()
    assert body["report"]["risk_level"] == "high"
    signal_ids = {finding["signal_id"] for finding in body["report"]["findings"]}
    assert {"file_double_extension", "vt_file_reputation"} <= signal_ids
    assert hub.calls == [("vt_file_report", {"sha256": SHA})]

    history = (await api_client.get("/checks", headers=headers)).json()
    assert history[0]["kind"] == "file"
    assert history[0]["target_display"] == "Рахунок.pdf.exe"


async def test_unknown_file_is_not_called_safe(
    api_client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    use_hub(monkeypatch, {"vt_file_report": {"found": False, "sha256": SHA}})
    headers = await login(api_client)
    response = await api_client.post(
        "/files/check",
        json={"sha256": SHA, "file_name": "tool.exe", "size": 2048, "magic": PE},
        headers=headers,
    )

    assert response.json()["report"]["risk_level"] == "unknown"


async def test_invalid_payload_is_rejected(api_client: AsyncClient) -> None:
    headers = await login(api_client)
    bad_hash = await api_client.post(
        "/files/check", json={"sha256": "xyz", "file_name": "a.exe", "size": 1}, headers=headers
    )
    extra = await api_client.post(
        "/files/check",
        json={"sha256": SHA, "file_name": "a.exe", "size": 1, "content": "AAAA"},
        headers=headers,
    )
    assert bad_hash.status_code == 422
    assert extra.status_code == 422


async def test_foreign_conversation_is_rejected_before_virustotal_lookup(
    api_client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    hub = use_hub(monkeypatch, {"vt_file_report": {"found": False, "sha256": SHA}})
    owner = await login(api_client, "owner-files@example.com")
    stranger = await login(api_client, "stranger-files@example.com")
    foreign_chat = str(uuid.uuid4())

    created = await api_client.post(
        "/files/check",
        json={
            "sha256": SHA,
            "file_name": "invoice.exe",
            "size": 1024,
            "magic": PE,
            "conversation_id": foreign_chat,
        },
        headers=owner,
    )
    assert created.status_code == 200
    hub.calls.clear()

    rejected = await api_client.post(
        "/files/check",
        json={
            "sha256": SHA,
            "file_name": "stranger.exe",
            "size": 1024,
            "magic": PE,
            "conversation_id": foreign_chat,
        },
        headers=stranger,
    )
    assert rejected.status_code == 404
    assert hub.calls == []
    history = (await api_client.get("/checks", headers=stranger)).json()
    assert history == []
