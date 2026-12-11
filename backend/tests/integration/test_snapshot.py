from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.agent.collection import ToolCaller, collect_email, collect_url
from app.analysis.risk_score import risk_score
from app.api import system
from app.config import settings
from app.db.models import ServiceCache
from app.enums import RiskLevel
from app.mcp_client.client import McpHub
from app.mcp_client.snapshot import SnapshotError, SnapshotStore, parse_snapshot

SNAPSHOT = Path(__file__).resolve().parents[3] / "data" / "snapshot" / "services.json"
LIBRARY = "https://library.example/catalog"


@pytest.fixture
def snapshot_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    copy = tmp_path / "services.json"
    shutil.copyfile(SNAPSHOT, copy)
    monkeypatch.setattr(settings, "data_snapshot_path", str(copy))

    async def unresolved(host: str) -> None:
        return None

    monkeypatch.setattr("app.agent.collection.host_is_public", unresolved)
    monkeypatch.setattr("app.agent.loop.host_is_public", unresolved)
    return copy


def edit(path: Path, tool: str, key: str, **changes: Any) -> None:
    data = json.loads(path.read_text(encoding="utf-8"))
    data["records"][tool][key].update(changes)
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    stat = path.stat()
    os.utime(path, (stat.st_atime, stat.st_mtime + 5))


async def url_level(url: str) -> tuple[RiskLevel, list[str]]:
    caller = ToolCaller(McpHub(), None, max_calls=8)
    collected = await collect_url(url, caller)
    risk = risk_score(collected.signals, collected.sources_answered, collected.sources_failed)
    return risk.level, collected.warnings


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        (LIBRARY, RiskLevel.LOW),
        ("https://parcel-delivery.example/pay", RiskLevel.HIGH),
        ("https://new-shop.example/", RiskLevel.MEDIUM),
        ("https://not-in-snapshot.example/", RiskLevel.UNKNOWN),
    ],
)
async def test_snapshot_covers_normal_alternative_boundary_and_missing_cases(
    snapshot_file: Path, url: str, expected: RiskLevel
) -> None:
    level, warnings = await url_level(url)
    assert level is expected
    assert any("знімком даних від 2026-12-01" in warning for warning in warnings)


async def test_changing_one_fact_changes_the_verdict(snapshot_file: Path) -> None:
    before, _ = await url_level(LIBRARY)
    edit(snapshot_file, "vt_url_report", LIBRARY, malicious=5)
    after, _ = await url_level(LIBRARY)

    assert before is RiskLevel.LOW
    assert after is RiskLevel.HIGH


async def test_breached_and_clean_mailboxes(snapshot_file: Path) -> None:
    hub = McpHub()
    breached = await collect_email("student@school.example", ToolCaller(hub, None))
    clean = await collect_email("clean@school.example", ToolCaller(hub, None))

    assert {signal.signal_id for signal in breached.signals} == {"email_breaches"}
    assert clean.signals == []


async def test_snapshot_mode_sends_nothing_and_caches_nothing(
    snapshot_file: Path, session_factory: async_sessionmaker[AsyncSession]
) -> None:
    hub = McpHub()
    await hub.start()
    assert set(hub.status.values()) == {"snapshot"}

    refused = await hub.call("urlscan_submit", {"url": LIBRARY})
    assert refused.ok is False
    assert "нікуди не надсилаються" in (refused.error_message or "")
    assert (await hub.call("vt_configured", {})).data == {"configured": False}

    async with session_factory() as session:
        caller = ToolCaller(hub, session, max_calls=8)
        await collect_url(LIBRARY, caller)
        await session.commit()
        assert (await session.scalars(select(ServiceCache))).all() == []


async def test_chat_report_marks_snapshot_estimate(
    api_client: AsyncClient, snapshot_file: Path
) -> None:
    token = (
        await api_client.post(
            "/auth/register", json={"email": "snap@example.com", "password": "StrongPass123!"}
        )
    ).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    first = (
        await api_client.post("/chat", json={"message": f"Перевір {LIBRARY}"}, headers=headers)
    ).json()
    edit(snapshot_file, "vt_url_report", LIBRARY, malicious=5)
    second = (
        await api_client.post("/chat", json={"message": f"Перевір {LIBRARY}"}, headers=headers)
    ).json()

    assert first["report"]["risk_level"] == "low"
    assert second["report"]["risk_level"] == "high"
    assert any("знімком даних" in warning for warning in second["warnings"])


def test_malformed_snapshot_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(SnapshotError):
        parse_snapshot({"records": {}})
    with pytest.raises(SnapshotError):
        parse_snapshot({"captured_at": "2026-12-01", "records": {"vt_submit_url": {}}})
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    result = SnapshotStore(broken).lookup("vt_url_report", {"url": LIBRARY})
    assert result.ok is False
    assert "JSON" in (result.error_message or "")


async def test_health_reports_snapshot_mode_and_date(
    api_client: AsyncClient, snapshot_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def database_ok() -> str:
        return "ok"

    monkeypatch.setattr(system, "_database_status", database_ok)
    snapshot_health = (await api_client.get("/health")).json()
    monkeypatch.setattr(settings, "data_snapshot_path", None)
    live_health = (await api_client.get("/health")).json()

    assert snapshot_health["data_mode"] == "snapshot"
    assert snapshot_health["snapshot_captured_at"] == "2026-12-01T09:00:00Z"
    assert live_health["data_mode"] == "live"
    assert live_health["snapshot_captured_at"] is None
