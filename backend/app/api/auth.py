import math
from typing import Any

from fastapi import APIRouter, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.api.deps import CurrentUser, DbSession
from app.config import settings
from app.db.models import User
from app.schemas.auth import LoginRequest, RegisterRequest, TokenResponse, UserOut
from app.services.auth import create_access_token, hash_password, verify_password
from app.services.oauth import configured_providers
from app.services.throttle import SlidingWindowLimiter

router = APIRouter(prefix="/auth", tags=["auth"])


_login_failures_by_email = SlidingWindowLimiter(
    settings.login_max_failures_per_email, settings.login_throttle_window_minutes * 60
)
_login_failures_by_ip = SlidingWindowLimiter(
    settings.login_max_failures_per_ip, settings.login_throttle_window_minutes * 60
)
_registrations_by_ip = SlidingWindowLimiter(settings.register_max_per_ip_hour, 3600)


def reset_auth_throttles() -> None:
    for limiter in (_login_failures_by_email, _login_failures_by_ip, _registrations_by_ip):
        limiter.clear()


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _too_many(retry_after: int, action: str) -> HTTPException:
    minutes = max(1, math.ceil(retry_after / 60))
    return HTTPException(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        detail=f"Забагато спроб {action}. Спробуйте через {minutes} хв.",
        headers={"Retry-After": str(retry_after)},
    )


def _token_response(user: User) -> TokenResponse:
    return TokenResponse(
        access_token=create_access_token(user.id),
        expires_in=settings.access_token_ttl_minutes * 60,
        user=UserOut.model_validate(user),
    )


@router.post("/register", status_code=status.HTTP_201_CREATED)
async def register(payload: RegisterRequest, request: Request, session: DbSession) -> TokenResponse:
    ip = _client_ip(request)
    retry_after = _registrations_by_ip.retry_after(ip)
    if retry_after:
        raise _too_many(retry_after, "реєстрації")
    _registrations_by_ip.hit(ip)

    email = str(payload.email).strip().lower()
    existing = await session.scalar(select(User).where(User.email == email))
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Ця пошта вже зареєстрована",
        )

    user = User(email=email, password_hash=hash_password(payload.password))
    session.add(user)
    try:
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Ця пошта вже зареєстрована",
        ) from exc
    await session.refresh(user)
    return _token_response(user)


@router.post("/login")
async def login(payload: LoginRequest, request: Request, session: DbSession) -> TokenResponse:
    email = str(payload.email).strip().lower()
    ip = _client_ip(request)
    retry_after = max(
        _login_failures_by_email.retry_after(email), _login_failures_by_ip.retry_after(ip)
    )
    if retry_after:
        raise _too_many(retry_after, "входу")

    demo_blocked = not settings.demo_enabled and email == settings.demo_email.strip().lower()
    user = None if demo_blocked else await session.scalar(select(User).where(User.email == email))
    if (
        user is None
        or not user.password_hash
        or not verify_password(payload.password, user.password_hash)
    ):
        _login_failures_by_email.hit(email)
        _login_failures_by_ip.hit(ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Невірна пошта або пароль",
        )
    _login_failures_by_email.reset(email)
    return _token_response(user)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout() -> None:
    # Tokens are stateless; the client removes the bearer token.
    return None


@router.get("/me")
async def me(user: CurrentUser) -> UserOut:
    return UserOut.model_validate(user)


@router.get("/options")
async def options() -> dict[str, Any]:
    return {
        "providers": [
            {"id": provider.name, "title": provider.title}
            for provider in configured_providers().values()
        ],
        "demo_enabled": settings.demo_enabled,
    }
