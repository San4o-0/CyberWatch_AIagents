from __future__ import annotations

import asyncio
import logging
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.config import settings
from app.db.models import LabScan, User
from app.enums import RiskLevel, RunStatus, UserRole
from app.lab.runner import LabRunner
from app.schemas.lab import LabResponse
from app.services.auth import hash_password


class FakeZap:
    async def version(self) -> str:
        return "2.15.0"

    async def start_spider(self, target: str) -> str:
        return "spider-1"

    async def spider_status(self, scan_id: str) -> int:
        return 100

    async def start_active(self, target: str) -> str:
        return "active-1"

    async def active_status(self, scan_id: str) -> int:
        return 100

    async def alerts(self, target: str) -> list[dict[str, Any]]:
        return [
            {
                "pluginId": "40018",
                "name": "SQL Injection",
                "risk": "High",
                "confidence": "Medium",
                "url": "http://juice-shop:3000/rest/user/login",
                "param": "email",
                "description": "SQL injection may be possible.",
                "solution": "Use parameterized queries.",
                "cweid": "89",
                "wascid": "19",
            },
            {
                "pluginId": "10020",
                "name": "Missing Anti-clickjacking Header",
                "risk": "Medium",
                "confidence": "High",
                "url": "http://juice-shop:3000/",
            },
        ]


class FakeRunner:
    async def run(self, session: AsyncSession, user_id: Any, target: str) -> LabResponse:
        return LabResponse(
            scan_id=None,
            status=RunStatus.COMPLETED,
            target_display=target,
            report=None,
            warnings=[],
            trace_id="trace",
        )


@pytest.fixture(autouse=True)
def _lab_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "lab_mode", True)
    monkeypatch.setattr(settings, "lab_scan_timeout_s", 30)


async def make_user(session: AsyncSession) -> User:
    user = User(email="lab@example.com", password_hash=hash_password("StrongPass123!"))
    session.add(user)
    await session.commit()
    await session.refresh(user)
    return user


async def test_lab_runner(db_session: AsyncSession) -> None:
    user = await make_user(db_session)
    response = await LabRunner(zap_factory=lambda: FakeZap()).run(
        db_session,
        user.id,
        "http://juice-shop:3000",
    )
    assert response.status is RunStatus.COMPLETED
    assert response.report is not None
    assert response.report.risk_level is RiskLevel.HIGH
    assert any(alert.name == "SQL Injection" for alert in response.report.alerts)
    assert "дозвіл" in response.report.limitations

    scans = (await db_session.scalars(select(LabScan).where(LabScan.user_id == user.id))).all()
    assert len(scans) == 1
    assert scans[0].risk_level == "high"


async def register(client: AsyncClient, email: str) -> str:
    response = await client.post(
        "/auth/register", json={"email": email, "password": "StrongPass123!"}
    )
    assert response.status_code == 201, response.text
    return response.json()["access_token"]


async def operator(
    client: AsyncClient, factory: async_sessionmaker[AsyncSession], email: str
) -> dict[str, str]:
    token = await register(client, email)
    async with factory() as session:
        user = await session.scalar(select(User).where(User.email == email))
        assert user is not None
        user.role = UserRole.LAB_OPERATOR.value
        await session.commit()
    return {"Authorization": f"Bearer {token}"}


async def scan_count(factory: async_sessionmaker[AsyncSession]) -> int:
    async with factory() as session:
        return len((await session.scalars(select(LabScan))).all())


async def test_lab_api_disabled(api_client: AsyncClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "lab_mode", False)
    token = await register(api_client, "lab-disabled@example.com")
    response = await api_client.post(
        "/lab/scan",
        headers={"Authorization": f"Bearer {token}"},
        json={"target": "http://juice-shop:3000", "confirmed": True},
    )
    assert response.status_code == 404


async def test_lab_api_allowed_for_operator(
    api_client: AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("app.api.lab.LabRunner", lambda: FakeRunner())
    headers = await operator(api_client, session_factory, "lab-api@example.com")
    me = (await api_client.get("/auth/me", headers=headers)).json()
    assert me["role"] == "lab_operator"
    response = await api_client.post(
        "/lab/scan", headers=headers, json={"target": "http://juice-shop:3000", "confirmed": True}
    )
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "completed"


async def test_regular_user_cannot_start_active_scan(
    api_client: AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    def forbidden_runner() -> FakeRunner:
        raise AssertionError("runner must not start for a user without the role")

    monkeypatch.setattr("app.api.lab.LabRunner", forbidden_runner)
    token = await register(api_client, "student@example.com")
    me = (await api_client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})).json()
    assert me["role"] == "user"

    with caplog.at_level(logging.WARNING, logger="cyberwatch.lab"):
        response = await api_client.post(
            "/lab/scan",
            headers={"Authorization": f"Bearer {token}"},
            json={"target": "http://juice-shop:3000", "confirmed": True},
        )

    assert response.status_code == 403
    assert "оператор лабораторії" in response.json()["detail"]
    assert await scan_count(session_factory) == 0
    denied = [record for record in caplog.records if record.getMessage() == "lab scan denied"]
    assert len(denied) == 1
    fields = denied[0].extra_fields  # type: ignore[attr-defined]
    assert fields["event"] == "permission_denied"
    assert fields["reason"] == "role"
    assert "student@example.com" not in str(fields)
    assert "juice-shop" not in str(fields)


async def test_operator_must_confirm_permission(
    api_client: AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("app.api.lab.LabRunner", lambda: FakeRunner())
    headers = await operator(api_client, session_factory, "lab-confirm@example.com")
    response = await api_client.post(
        "/lab/scan", headers=headers, json={"target": "http://juice-shop:3000"}
    )
    assert response.status_code == 428
    assert await scan_count(session_factory) == 0


async def test_same_scan_cannot_run_twice(
    api_client: AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    started = asyncio.Event()
    release = asyncio.Event()

    class SlowRunner(FakeRunner):
        async def run(self, session: AsyncSession, user_id: Any, target: str) -> LabResponse:
            started.set()
            await release.wait()
            return await super().run(session, user_id, target)

    monkeypatch.setattr("app.api.lab.LabRunner", lambda: SlowRunner())
    headers = await operator(api_client, session_factory, "lab-twice@example.com")
    body = {"target": "http://juice-shop:3000", "confirmed": True}

    first = asyncio.create_task(api_client.post("/lab/scan", headers=headers, json=body))
    await asyncio.wait_for(started.wait(), timeout=5)
    second = await api_client.post("/lab/scan", headers=headers, json=body)
    release.set()

    assert second.status_code == 409
    assert (await first).status_code == 200
    third = await api_client.post("/lab/scan", headers=headers, json=body)
    assert third.status_code == 200


async def test_lab_api_accepts_any_target(
    api_client: AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("app.api.lab.LabRunner", lambda: FakeRunner())
    headers = await operator(api_client, session_factory, "lab-public@example.com")
    response = await api_client.post(
        "/lab/scan", headers=headers, json={"target": "https://example.com", "confirmed": True}
    )
    assert response.status_code == 200, response.text
    assert response.json()["target_display"] == "https://example.com/"


async def test_lab_api_rejects_malformed_target(
    api_client: AsyncClient, session_factory: async_sessionmaker[AsyncSession]
) -> None:
    headers = await operator(api_client, session_factory, "lab-malformed@example.com")
    response = await api_client.post(
        "/lab/scan", headers=headers, json={"target": "ftp://example.com", "confirmed": True}
    )
    assert response.status_code == 403
