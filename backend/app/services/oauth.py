from __future__ import annotations

import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlencode

import httpx
import jwt

from app.config import settings

STATE_COOKIE = "cw_oauth_nonce"
_STATE_TYPE = "oauth_state"
_HTTP_TIMEOUT_S = 10.0


class OAuthError(Exception):
    pass


@dataclass(frozen=True)
class OAuthProvider:
    name: str
    title: str
    authorize_url: str
    token_url: str
    scope: str
    client_id: str
    client_secret: str
    extra_params: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class OAuthIdentity:
    provider: str
    subject: str
    email: str


def configured_providers() -> dict[str, OAuthProvider]:
    candidates = (
        OAuthProvider(
            name="github",
            title="GitHub",
            authorize_url="https://github.com/login/oauth/authorize",
            token_url="https://github.com/login/oauth/access_token",
            scope="read:user user:email",
            client_id=settings.github_client_id,
            client_secret=settings.github_client_secret,
            extra_params=(("allow_signup", "true"),),
        ),
        OAuthProvider(
            name="google",
            title="Google",
            authorize_url="https://accounts.google.com/o/oauth2/v2/auth",
            token_url="https://oauth2.googleapis.com/token",
            scope="openid email",
            client_id=settings.google_client_id,
            client_secret=settings.google_client_secret,
            extra_params=(("response_type", "code"), ("prompt", "select_account")),
        ),
    )
    return {
        provider.name: provider
        for provider in candidates
        if provider.client_id and provider.client_secret
    }


def redirect_uri(provider: str) -> str:
    return f"{settings.public_base_url.rstrip('/')}/api/auth/oauth/{provider}/callback"


def new_state(provider: str) -> tuple[str, str]:
    nonce = secrets.token_urlsafe(24)
    now = datetime.now(UTC)
    state = jwt.encode(
        {
            "typ": _STATE_TYPE,
            "provider": provider,
            "nonce": nonce,
            "iat": now,
            "exp": now + timedelta(minutes=settings.oauth_state_ttl_minutes),
        },
        settings.secret_key,
        algorithm=settings.jwt_algorithm,
    )
    return state, nonce


def verify_state(state: str, provider: str, cookie_nonce: str | None) -> None:
    try:
        payload = jwt.decode(state, settings.secret_key, algorithms=[settings.jwt_algorithm])
    except jwt.InvalidTokenError as exc:
        raise OAuthError("Сесія входу застаріла. Спробуйте ще раз.") from exc
    if payload.get("typ") != _STATE_TYPE or payload.get("provider") != provider:
        raise OAuthError("Некоректний запит входу.")
    nonce = str(payload.get("nonce") or "")
    if not cookie_nonce or not secrets.compare_digest(nonce, cookie_nonce):
        raise OAuthError("Вхід розпочато в іншому вікні або браузері. Спробуйте ще раз.")


def authorization_url(provider: OAuthProvider, state: str) -> str:
    params = {
        "client_id": provider.client_id,
        "redirect_uri": redirect_uri(provider.name),
        "scope": provider.scope,
        "state": state,
        **dict(provider.extra_params),
    }
    return f"{provider.authorize_url}?{urlencode(params)}"


async def _exchange_code(client: httpx.AsyncClient, provider: OAuthProvider, code: str) -> str:
    response = await client.post(
        provider.token_url,
        data={
            "client_id": provider.client_id,
            "client_secret": provider.client_secret,
            "code": code,
            "redirect_uri": redirect_uri(provider.name),
            "grant_type": "authorization_code",
        },
        headers={"Accept": "application/json"},
    )
    payload = _json(response)
    token = payload.get("access_token")
    if response.status_code != 200 or not isinstance(token, str) or not token:
        raise OAuthError(f"{provider.title} не підтвердив вхід.")
    return token


def _json(response: httpx.Response) -> dict[str, Any]:
    try:
        payload = response.json()
    except ValueError:
        return {}
    return payload if isinstance(payload, dict) else {}


async def _github_identity(client: httpx.AsyncClient, token: str) -> OAuthIdentity:
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}
    user = await client.get("https://api.github.com/user", headers=headers)
    emails = await client.get("https://api.github.com/user/emails", headers=headers)
    user_data = _json(user)
    subject = user_data.get("id")
    if user.status_code != 200 or subject is None:
        raise OAuthError("Не вдалося отримати профіль GitHub.")
    try:
        email_items = emails.json() if emails.status_code == 200 else []
    except ValueError:
        email_items = []
    primary = next(
        (
            item
            for item in email_items
            if isinstance(item, dict) and item.get("primary") and item.get("verified")
        ),
        None,
    )
    if primary is None or not isinstance(primary.get("email"), str):
        raise OAuthError("У GitHub немає підтвердженої основної пошти.")
    return OAuthIdentity(provider="github", subject=str(subject), email=primary["email"])


async def _google_identity(client: httpx.AsyncClient, token: str) -> OAuthIdentity:
    response = await client.get(
        "https://openidconnect.googleapis.com/v1/userinfo",
        headers={"Authorization": f"Bearer {token}"},
    )
    data = _json(response)
    subject = data.get("sub")
    email = data.get("email")
    if response.status_code != 200 or not subject or not isinstance(email, str):
        raise OAuthError("Не вдалося отримати профіль Google.")
    if data.get("email_verified") is not True:
        raise OAuthError("Пошта в Google не підтверджена.")
    return OAuthIdentity(provider="google", subject=str(subject), email=email)


async def fetch_identity(provider: OAuthProvider, code: str) -> OAuthIdentity:
    async with httpx.AsyncClient(timeout=_HTTP_TIMEOUT_S) as client:
        try:
            token = await _exchange_code(client, provider, code)
            if provider.name == "github":
                return await _github_identity(client, token)
            return await _google_identity(client, token)
        except httpx.HTTPError as exc:
            raise OAuthError(f"{provider.title} зараз недоступний. Спробуйте пізніше.") from exc
