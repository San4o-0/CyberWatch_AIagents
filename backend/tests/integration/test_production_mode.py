from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.config import DEFAULT_SECRET_KEY, Settings, production_problems, settings
from app.db.models import User
from app.main import app
from app.services.auth import hash_password

SAFE_SECRET = "x" * 48


def production_settings(**overrides: object) -> Settings:
    values: dict[str, object] = {
        "environment": "production",
        "secret_key": SAFE_SECRET,
        "demo_enabled": False,
        "public_base_url": "https://cyberwatch.example",
    }
    values.update(overrides)
    return Settings(**values)  # type: ignore[arg-type]


def test_safe_production_config_has_no_problems() -> None:
    assert production_problems(production_settings()) == []


@pytest.mark.parametrize(
    ("overrides", "fragment"),
    [
        ({"secret_key": DEFAULT_SECRET_KEY}, "SECRET_KEY"),
        ({"secret_key": "short"}, "SECRET_KEY"),
        ({"demo_enabled": True}, "DEMO_ENABLED"),
        ({"public_base_url": "http://cyberwatch.example"}, "PUBLIC_BASE_URL"),
    ],
)
def test_unsafe_production_config_is_reported(overrides: dict[str, object], fragment: str) -> None:
    problems = production_problems(production_settings(**overrides))
    assert any(fragment in problem for problem in problems)


def test_development_config_is_not_checked() -> None:
    assert production_problems(Settings(environment="development")) == []


def test_app_refuses_to_start_with_unsafe_production_config(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "environment", "production")
    monkeypatch.setattr(settings, "secret_key", DEFAULT_SECRET_KEY)
    with pytest.raises(RuntimeError, match="SECRET_KEY"), TestClient(app):
        pass


async def test_demo_login_is_blocked_when_demo_disabled(
    api_client: AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async with session_factory() as session:
        session.add(
            User(email=settings.demo_email, password_hash=hash_password(settings.demo_password))
        )
        await session.commit()
    credentials = {"email": settings.demo_email, "password": settings.demo_password}

    assert (await api_client.post("/auth/login", json=credentials)).status_code == 200
    monkeypatch.setattr(settings, "demo_enabled", False)
    assert (await api_client.post("/auth/login", json=credentials)).status_code == 401
    assert (await api_client.get("/auth/options")).json()["demo_enabled"] is False
