from __future__ import annotations

from urllib.parse import parse_qs, unquote, urlparse

import pytest
import respx
from httpx import AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.config import settings
from app.db.models import OAuthAccount, User
from app.services import oauth
from app.services.auth import decode_access_token, hash_password


@pytest.fixture(autouse=True)
def _providers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "public_base_url", "http://test")
    monkeypatch.setattr(settings, "github_client_id", "gh-client")
    monkeypatch.setattr(settings, "github_client_secret", "gh-secret")
    monkeypatch.setattr(settings, "google_client_id", "")
    monkeypatch.setattr(settings, "google_client_secret", "")


def identity_returning(identity: oauth.OAuthIdentity):  # type: ignore[no-untyped-def]
    async def fake_fetch(provider: oauth.OAuthProvider, code: str) -> oauth.OAuthIdentity:
        assert code == "code-1"
        return identity

    return fake_fetch


async def start_login(client: AsyncClient) -> tuple[str, str]:
    response = await client.get("/auth/oauth/github/start")
    assert response.status_code == 302
    location = response.headers["location"]
    state = parse_qs(urlparse(location).query)["state"][0]
    nonce = response.cookies[oauth.STATE_COOKIE]
    return state, nonce


async def finish_login(client: AsyncClient, state: str, nonce: str | None) -> str:
    headers = {"Cookie": f"{oauth.STATE_COOKIE}={nonce}"} if nonce else {}
    client.cookies.clear()
    response = await client.get(
        "/auth/oauth/github/callback",
        params={"code": "code-1", "state": state},
        headers=headers,
    )
    assert response.status_code == 302
    location = response.headers["location"]
    assert location.startswith("http://test/login#")
    return location.split("#", 1)[1]


async def test_providers_list_only_configured(api_client: AsyncClient) -> None:
    response = await api_client.get("/auth/oauth/providers")
    assert response.json() == {"providers": [{"id": "github", "title": "GitHub"}]}
    assert (await api_client.get("/auth/oauth/google/start")).status_code == 404


async def test_start_redirects_to_github_with_state(api_client: AsyncClient) -> None:
    response = await api_client.get("/auth/oauth/github/start")
    location = urlparse(response.headers["location"])
    query = parse_qs(location.query)

    assert f"{location.scheme}://{location.netloc}{location.path}" == (
        "https://github.com/login/oauth/authorize"
    )
    assert query["client_id"] == ["gh-client"]
    assert query["redirect_uri"] == ["http://test/api/auth/oauth/github/callback"]
    assert "httponly" in response.headers["set-cookie"].lower()


async def test_login_creates_user_and_reuses_account(
    api_client: AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    identity = oauth.OAuthIdentity(provider="github", subject="42", email="Octo@Example.com")
    monkeypatch.setattr(oauth, "fetch_identity", identity_returning(identity))

    first = await finish_login(api_client, *await start_login(api_client))
    second = await finish_login(api_client, *await start_login(api_client))

    assert first.startswith("oauth_token=") and second.startswith("oauth_token=")
    first_user = decode_access_token(first.removeprefix("oauth_token="))
    assert decode_access_token(second.removeprefix("oauth_token=")) == first_user
    async with session_factory() as session:
        user = await session.get(User, first_user)
        accounts = await session.scalar(select(func.count()).select_from(OAuthAccount))
    assert user is not None
    assert user.email == "octo@example.com"
    assert user.password_hash is None
    assert accounts == 1

    password_login = await api_client.post(
        "/auth/login", json={"email": "octo@example.com", "password": "anything123"}
    )
    assert password_login.status_code == 401


async def test_login_links_existing_password_account(
    api_client: AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async with session_factory() as session:
        existing = User(email="dev@example.com", password_hash=hash_password("StrongPass123!"))
        session.add(existing)
        await session.commit()
        existing_id = existing.id
    identity = oauth.OAuthIdentity(provider="github", subject="7", email="dev@example.com")
    monkeypatch.setattr(oauth, "fetch_identity", identity_returning(identity))

    fragment = await finish_login(api_client, *await start_login(api_client))

    assert decode_access_token(fragment.removeprefix("oauth_token=")) == existing_id
    password_login = await api_client.post(
        "/auth/login", json={"email": "dev@example.com", "password": "StrongPass123!"}
    )
    assert password_login.status_code == 200


async def test_callback_without_state_cookie_is_rejected(
    api_client: AsyncClient,
    session_factory: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    identity = oauth.OAuthIdentity(provider="github", subject="9", email="csrf@example.com")
    monkeypatch.setattr(oauth, "fetch_identity", identity_returning(identity))
    state, _ = await start_login(api_client)

    fragment = await finish_login(api_client, state, None)

    assert fragment.startswith("oauth_error=")
    assert "іншому вікні" in unquote(fragment)
    async with session_factory() as session:
        assert await session.scalar(select(func.count()).select_from(User)) == 0


async def test_provider_error_is_reported(api_client: AsyncClient) -> None:
    response = await api_client.get(
        "/auth/oauth/github/callback", params={"error": "access_denied"}
    )
    assert response.status_code == 302
    assert "oauth_error=" in response.headers["location"]


def github_provider() -> oauth.OAuthProvider:
    return oauth.configured_providers()["github"]


def google_provider() -> oauth.OAuthProvider:
    return oauth.OAuthProvider(
        name="google",
        title="Google",
        authorize_url="https://accounts.google.com/o/oauth2/v2/auth",
        token_url="https://oauth2.googleapis.com/token",
        scope="openid email",
        client_id="g-client",
        client_secret="g-secret",
    )


async def test_github_identity_uses_primary_verified_email() -> None:
    with respx.mock(assert_all_called=True) as mock:
        mock.post("https://github.com/login/oauth/access_token").respond(
            200, json={"access_token": "gho_token"}
        )
        mock.get("https://api.github.com/user").respond(200, json={"id": 42, "login": "octo"})
        mock.get("https://api.github.com/user/emails").respond(
            200,
            json=[
                {"email": "alt@example.com", "primary": False, "verified": True},
                {"email": "octo@example.com", "primary": True, "verified": True},
            ],
        )
        identity = await oauth.fetch_identity(github_provider(), "code")

    assert identity == oauth.OAuthIdentity("github", "42", "octo@example.com")


async def test_github_without_verified_email_is_rejected() -> None:
    with respx.mock() as mock:
        mock.post("https://github.com/login/oauth/access_token").respond(
            200, json={"access_token": "gho_token"}
        )
        mock.get("https://api.github.com/user").respond(200, json={"id": 42})
        mock.get("https://api.github.com/user/emails").respond(
            200, json=[{"email": "octo@example.com", "primary": True, "verified": False}]
        )
        with pytest.raises(oauth.OAuthError):
            await oauth.fetch_identity(github_provider(), "code")


async def test_google_requires_verified_email() -> None:
    with respx.mock() as mock:
        mock.post("https://oauth2.googleapis.com/token").respond(
            200, json={"access_token": "ya29.token"}
        )
        mock.get("https://openidconnect.googleapis.com/v1/userinfo").respond(
            200, json={"sub": "1001", "email": "g@example.com", "email_verified": False}
        )
        with pytest.raises(oauth.OAuthError):
            await oauth.fetch_identity(google_provider(), "code")


async def test_failed_code_exchange_is_rejected() -> None:
    with respx.mock() as mock:
        mock.post("https://github.com/login/oauth/access_token").respond(
            200, json={"error": "bad_verification_code"}
        )
        with pytest.raises(oauth.OAuthError):
            await oauth.fetch_identity(github_provider(), "code")
