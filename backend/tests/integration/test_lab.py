from __future__ import annotations

from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.db.models import LabScan, User
from app.enums import RiskLevel, RunStatus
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


async def test_lab_api_disabled(api_client: AsyncClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "lab_mode", False)
    token = await register(api_client, "lab-disabled@example.com")
    response = await api_client.post(
        "/lab/scan",
        headers={"Authorization": f"Bearer {token}"},
        json={"target": "http://juice-shop:3000"},
    )
    assert response.status_code == 404


async def test_lab_api_allowed(api_client: AsyncClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.api.lab.LabRunner", lambda: FakeRunner())
    token = await register(api_client, "lab-api@example.com")
    response = await api_client.post(
        "/lab/scan",
        headers={"Authorization": f"Bearer {token}"},
        json={"target": "http://juice-shop:3000"},
    )
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "completed"


async def test_lab_api_accepts_any_target(
    api_client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.api.lab.LabRunner", lambda: FakeRunner())
    token = await register(api_client, "lab-public@example.com")
    response = await api_client.post(
        "/lab/scan",
        headers={"Authorization": f"Bearer {token}"},
        json={"target": "https://example.com"},
    )
    assert response.status_code == 200, response.text
    assert response.json()["target_display"] == "https://example.com/"


async def test_lab_api_rejects_malformed_target(api_client: AsyncClient) -> None:
    token = await register(api_client, "lab-malformed@example.com")
    response = await api_client.post(
        "/lab/scan",
        headers={"Authorization": f"Bearer {token}"},
        json={"target": "ftp://example.com"},
    )
    assert response.status_code == 403
