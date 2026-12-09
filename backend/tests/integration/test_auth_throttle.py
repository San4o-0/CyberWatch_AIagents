from __future__ import annotations

from httpx import AsyncClient

from app.config import settings


async def register(client: AsyncClient, email: str) -> int:
    response = await client.post(
        "/auth/register", json={"email": email, "password": "StrongPass123!"}
    )
    return response.status_code


async def test_login_is_throttled_after_repeated_failures(api_client: AsyncClient) -> None:
    assert await register(api_client, "victim@example.com") == 201
    wrong = {"email": "victim@example.com", "password": "WrongPass123!"}
    for _ in range(settings.login_max_failures_per_email):
        assert (await api_client.post("/auth/login", json=wrong)).status_code == 401

    blocked = await api_client.post(
        "/auth/login", json={"email": "victim@example.com", "password": "StrongPass123!"}
    )
    assert blocked.status_code == 429
    assert int(blocked.headers["retry-after"]) > 0


async def test_successful_login_resets_email_failures(api_client: AsyncClient) -> None:
    assert await register(api_client, "forgetful@example.com") == 201
    wrong = {"email": "forgetful@example.com", "password": "WrongPass123!"}
    right = {"email": "forgetful@example.com", "password": "StrongPass123!"}
    for _ in range(settings.login_max_failures_per_email - 1):
        await api_client.post("/auth/login", json=wrong)
    assert (await api_client.post("/auth/login", json=right)).status_code == 200
    for _ in range(settings.login_max_failures_per_email - 1):
        assert (await api_client.post("/auth/login", json=wrong)).status_code == 401
    assert (await api_client.post("/auth/login", json=right)).status_code == 200


async def test_registration_is_limited_per_ip(api_client: AsyncClient) -> None:
    for index in range(settings.register_max_per_ip_hour):
        assert await register(api_client, f"user{index}@example.com") == 201
    assert await register(api_client, "one-more@example.com") == 429
