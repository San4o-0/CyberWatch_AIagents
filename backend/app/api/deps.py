import logging
import uuid
from typing import Annotated

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import User
from app.db.session import DB_ERRORS, get_session, safe_rollback
from app.services.auth import InvalidTokenError, decode_access_token

logger = logging.getLogger("cyberwatch.auth")

bearer_scheme = HTTPBearer(auto_error=False)

DbSession = Annotated[AsyncSession, Depends(get_session)]
Credentials = Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)]


def _unauthorized(detail: str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def _token_user_id(credentials: HTTPAuthorizationCredentials | None) -> uuid.UUID:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise _unauthorized("Потрібна авторизація")
    try:
        return decode_access_token(credentials.credentials)
    except InvalidTokenError as exc:
        raise _unauthorized("Недійсний або прострочений токен") from exc


async def get_current_user(credentials: Credentials, session: DbSession) -> User:
    user_id = _token_user_id(credentials)
    user = await session.get(User, user_id)
    if user is None:
        raise _unauthorized("Користувача не знайдено")
    return user


async def get_current_user_id(credentials: Credentials, session: DbSession) -> uuid.UUID:
    user_id = _token_user_id(credentials)
    try:
        user = await session.get(User, user_id)
    except DB_ERRORS:
        await safe_rollback(session)
        logger.warning("Database unavailable during auth, trusting signed token")
        return user_id
    if user is None:
        raise _unauthorized("Користувача не знайдено")
    return user_id


CurrentUser = Annotated[User, Depends(get_current_user)]
CurrentUserId = Annotated[uuid.UUID, Depends(get_current_user_id)]
