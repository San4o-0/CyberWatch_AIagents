from typing import Any

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.api.deps import CurrentUser, DbSession
from app.config import settings
from app.db.models import User
from app.schemas.auth import LoginRequest, RegisterRequest, TokenResponse, UserOut
from app.services.auth import create_access_token, hash_password, verify_password
from app.services.oauth import configured_providers

router = APIRouter(prefix="/auth", tags=["auth"])


def _token_response(user: User) -> TokenResponse:
    return TokenResponse(
        access_token=create_access_token(user.id),
        expires_in=settings.access_token_ttl_minutes * 60,
        user=UserOut.model_validate(user),
    )


@router.post("/register", status_code=status.HTTP_201_CREATED)
async def register(payload: RegisterRequest, session: DbSession) -> TokenResponse:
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
async def login(payload: LoginRequest, session: DbSession) -> TokenResponse:
    email = str(payload.email).strip().lower()
    demo_blocked = not settings.demo_enabled and email == settings.demo_email.strip().lower()
    user = None if demo_blocked else await session.scalar(select(User).where(User.email == email))
    if (
        user is None
        or not user.password_hash
        or not verify_password(payload.password, user.password_hash)
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Невірна пошта або пароль",
        )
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
