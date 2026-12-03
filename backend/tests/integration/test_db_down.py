from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from pathlib import Path

import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.agent.loop import DB_DOWN_WARNING, NO_DB_CONSENT_WARNING, AgentRunner
from app.db.session import get_session
from app.enums import RunStatus
from app.main import app
from app.services.auth import create_access_token
from tests.integration.test_agent import FakeHub, _public_host  # noqa: F401
from tests.integration.test_agent_model import empty_url_responses


@pytest_asyncio.fixture
async def broken_factory(tmp_path: Path) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'missing' / 'db.sqlite'}")
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


async def test_check_runs_without_database(
    broken_factory: async_sessionmaker[AsyncSession],
) -> None:
    hub = FakeHub(empty_url_responses())
    async with broken_factory() as session:
        response = await AgentRunner(hub=hub).run(
            session, uuid.uuid4(), "Чи безпечно перейти за https://example.com/login?"
        )

    assert response.status is RunStatus.PARTIAL
    assert response.report is not None
    assert response.pending_actions == []
    assert DB_DOWN_WARNING in response.warnings
    assert NO_DB_CONSENT_WARNING in response.warnings
    assert hub.count("vt_url_report") == 1


async def test_history_without_database(
    broken_factory: async_sessionmaker[AsyncSession],
) -> None:
    async with broken_factory() as session:
        response = await AgentRunner(hub=FakeHub({})).run(
            session, uuid.uuid4(), "Покажи мої попередні перевірки"
        )

    assert "тимчасово недоступна" in response.reply
    assert DB_DOWN_WARNING in response.warnings


async def test_api_degrades_without_database(
    broken_factory: async_sessionmaker[AsyncSession],
) -> None:
    async def broken_session() -> AsyncIterator[AsyncSession]:
        async with broken_factory() as session:
            yield session

    app.dependency_overrides[get_session] = broken_session
    headers = {"Authorization": f"Bearer {create_access_token(uuid.uuid4())}"}
    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            chat = await client.post(
                "/chat",
                json={"message": "Я ввів пароль на підозрілому сайті, що робити?"},
                headers=headers,
            )
            history = await client.get("/checks", headers=headers)
    finally:
        app.dependency_overrides.clear()

    assert chat.status_code == 200
    assert DB_DOWN_WARNING in chat.json()["warnings"]
    assert history.status_code == 503
