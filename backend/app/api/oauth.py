import logging
from urllib.parse import quote

from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import DbSession
from app.config import settings
from app.db.models import OAuthAccount, User
from app.db.session import DB_ERRORS, safe_rollback
from app.services import oauth
from app.services.auth import create_access_token

logger = logging.getLogger("cyberwatch.oauth")

router = APIRouter(prefix="/auth/oauth", tags=["auth"])


def _to_login(fragment: str) -> RedirectResponse:
    response = RedirectResponse(
        f"{settings.public_base_url.rstrip('/')}/login#{fragment}",
        status_code=status.HTTP_302_FOUND,
    )
    response.delete_cookie(oauth.STATE_COOKIE, path="/")
    return response


def _login_error(message: str) -> RedirectResponse:
    return _to_login(f"oauth_error={quote(message)}")


async def _user_for(session: AsyncSession, identity: oauth.OAuthIdentity) -> User:
    account = await session.scalar(
        select(OAuthAccount).where(
            OAuthAccount.provider == identity.provider,
            OAuthAccount.subject == identity.subject,
        )
    )
    if account is not None:
        linked = await session.get(User, account.user_id)
        if linked is not None:
            return linked

    email = identity.email.strip().lower()
    user = await session.scalar(select(User).where(User.email == email))
    if user is None:
        user = User(email=email, password_hash=None)
        session.add(user)
        await session.flush()
    session.add(
        OAuthAccount(
            user_id=user.id,
            provider=identity.provider,
            subject=identity.subject,
            email=email,
        )
    )
    await session.commit()
    return user


@router.get("/providers")
async def providers() -> dict[str, list[dict[str, str]]]:
    return {
        "providers": [
            {"id": provider.name, "title": provider.title}
            for provider in oauth.configured_providers().values()
        ]
    }


@router.get("/{provider}/start")
async def start(provider: str) -> RedirectResponse:
    config = oauth.configured_providers().get(provider)
    if config is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Вхід через цей сервіс не налаштовано",
        )
    state, nonce = oauth.new_state(provider)
    response = RedirectResponse(
        oauth.authorization_url(config, state), status_code=status.HTTP_302_FOUND
    )
    response.set_cookie(
        oauth.STATE_COOKIE,
        nonce,
        max_age=settings.oauth_state_ttl_minutes * 60,
        httponly=True,
        samesite="lax",
        secure=settings.public_base_url.startswith("https://"),
        path="/",
    )
    return response


@router.get("/{provider}/callback")
async def callback(
    provider: str,
    request: Request,
    session: DbSession,
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
) -> RedirectResponse:
    config = oauth.configured_providers().get(provider)
    if config is None:
        return _login_error("Вхід через цей сервіс не налаштовано.")
    if error:
        return _login_error("Вхід скасовано.")
    if not code or not state:
        return _login_error("Некоректна відповідь сервісу входу.")
    try:
        oauth.verify_state(state, provider, request.cookies.get(oauth.STATE_COOKIE))
        identity = await oauth.fetch_identity(config, code)
    except oauth.OAuthError as exc:
        return _login_error(str(exc))
    try:
        user = await _user_for(session, identity)
    except DB_ERRORS:
        await safe_rollback(session)
        logger.exception("Could not save OAuth login")
        return _login_error("База даних тимчасово недоступна. Спробуйте пізніше.")
    return _to_login(f"oauth_token={create_access_token(user.id)}")
