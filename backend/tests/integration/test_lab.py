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
from app.lab.runner import POLICY_NAME, LabRunner
from app.lab.zap import ZapError
from app.schemas.lab import LabResponse
from app.services.auth import hash_password


class FakeZap:
    def __init__(
        self, *, ajax_fails: bool = False, extra: list[dict[str, Any]] | None = None
    ) -> None:
        self.calls: list[tuple[str, Any]] = []
        self.ajax_fails = ajax_fails
        self.extra = extra or []

    async def version(self) -> str:
        return "2.17.1"

    async def new_session(self) -> None:
        self.calls.append(("new_session", None))

    async def ensure_policy(self, name: str, scanner_ids: list[str]) -> None:
        self.calls.append(("policy", (name, tuple(scanner_ids))))

    async def exclude_from_active_scan(self, regex: str) -> None:
        self.calls.append(("exclude", regex))

    async def start_ajax_spider(self, target: str, max_minutes: int) -> None:
        if self.ajax_fails:
            raise ZapError("ajax spider add-on missing")
        self.calls.append(("ajax", (target, max_minutes)))

    async def ajax_spider_running(self) -> bool:
        return False

    async def stop_ajax_spider(self) -> None:
        self.calls.append(("ajax_stop", None))

    async def set_active_limits(self, max_minutes: int, threads: int) -> None:
        self.calls.append(("limits", (max_minutes, threads)))

    async def start_spider(self, target: str) -> str:
        return "spider-1"

    async def spider_status(self, scan_id: str) -> int:
        return 100

    async def start_active(self, target: str, policy: str | None = None) -> str:
        self.calls.append(("active", (target, policy)))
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
            *self.extra,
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


async def test_lab_status_reports_operator_role_flag(
    api_client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def no_zap() -> tuple[bool, str | None]:
        return False, None

    monkeypatch.setattr("app.api.lab._zap_health", no_zap)
    response = await api_client.get("/lab/status")
    assert response.status_code == 200
    assert response.json()["requires_operator_role"] is False

    monkeypatch.setattr(settings, "lab_require_operator_role", True)
    response = await api_client.get("/lab/status")
    assert response.json()["requires_operator_role"] is True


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


async def test_regular_user_cannot_start_active_scan_when_operator_role_required(
    api_client: AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(settings, "lab_require_operator_role", True)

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


async def test_regular_user_can_start_active_scan_by_default(
    api_client: AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("app.api.lab.LabRunner", lambda: FakeRunner())
    token = await register(api_client, "student-scan@example.com")
    response = await api_client.post(
        "/lab/scan",
        headers={"Authorization": f"Bearer {token}"},
        json={"target": "https://example.com", "confirmed": True},
    )
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "completed"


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

    bare_domain = await api_client.post(
        "/lab/scan", headers=headers, json={"target": "example.org", "confirmed": True}
    )
    assert bare_domain.status_code == 200, bare_domain.text
    assert bare_domain.json()["target_display"] == "https://example.org/"


async def test_lab_api_rejects_malformed_target(
    api_client: AsyncClient, session_factory: async_sessionmaker[AsyncSession]
) -> None:
    headers = await operator(api_client, session_factory, "lab-malformed@example.com")
    response = await api_client.post(
        "/lab/scan", headers=headers, json={"target": "ftp://example.com", "confirmed": True}
    )
    assert response.status_code == 403


async def test_scan_uses_focused_policy_and_ajax_spider(db_session: AsyncSession) -> None:
    user = await make_user(db_session)
    zap = FakeZap()
    response = await LabRunner(zap_factory=lambda: zap).run(
        db_session, user.id, "http://juice-shop:3000"
    )

    calls = dict(zap.calls)
    policy_name, scanner_ids = calls["policy"]
    assert policy_name == POLICY_NAME
    assert {"40018", "40012", "6", "90020"} <= set(scanner_ids)
    assert "js|css" in calls["exclude"]
    assert calls["ajax"][0] == "http://juice-shop:3000/"
    assert calls["active"] == ("http://juice-shop:3000/", POLICY_NAME)
    assert response.status is RunStatus.COMPLETED
    assert response.report is not None
    assert response.report.explanation
    assert response.report.explanation_by == "template"


async def test_duplicate_alerts_are_grouped(db_session: AsyncSession) -> None:
    user = await make_user(db_session)
    duplicates = [
        {
            "pluginId": "10038",
            "name": "Content Security Policy (CSP) Header Not Set",
            "risk": "Medium",
            "url": f"http://juice-shop:3000/page-{index}",
            "solution": "Set the Content-Security-Policy header. Details follow.",
        }
        for index in range(70)
    ]
    response = await LabRunner(zap_factory=lambda: FakeZap(extra=duplicates)).run(
        db_session, user.id, "http://juice-shop:3000"
    )

    assert response.report is not None
    alerts = response.report.alerts
    csp = [alert for alert in alerts if alert.name.startswith("Content Security Policy")]
    assert len(csp) == 1
    assert csp[0].count == 70
    assert len(csp[0].urls) == 3
    assert csp[0].solution == "Set the Content-Security-Policy header."
    assert alerts[0].risk == "High"
    assert response.report.total_alerts == 72
    assert "3 типів проблем (72 сповіщень)" in response.report.summary


async def test_scan_continues_without_ajax_spider(db_session: AsyncSession) -> None:
    user = await make_user(db_session)
    zap = FakeZap(ajax_fails=True)
    response = await LabRunner(zap_factory=lambda: zap).run(
        db_session, user.id, "http://juice-shop:3000"
    )

    assert response.status is RunStatus.PARTIAL
    assert any("AJAX spider" in warning for warning in response.warnings)
    assert ("active", ("http://juice-shop:3000/", POLICY_NAME)) in zap.calls
