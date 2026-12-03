import asyncio
import contextlib
import socket
from collections.abc import AsyncIterator

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.config import settings

DB_ERRORS: tuple[type[Exception], ...] = (SQLAlchemyError, ConnectionError, socket.gaierror)
_DB_OR_TIMEOUT: tuple[type[Exception], ...] = (*DB_ERRORS, TimeoutError)

engine = create_async_engine(
    settings.database_url,
    echo=settings.database_echo,
    pool_pre_ping=True,
)
SessionLocal = async_sessionmaker(engine, expire_on_commit=False)


async def get_session() -> AsyncIterator[AsyncSession]:
    async with SessionLocal() as session:
        yield session


async def safe_rollback(session: AsyncSession) -> None:
    with contextlib.suppress(*_DB_OR_TIMEOUT):
        await session.rollback()


async def database_available(session: AsyncSession, timeout_s: float = 3.0) -> bool:
    try:
        async with asyncio.timeout(timeout_s):
            await session.execute(text("SELECT 1"))
    except _DB_OR_TIMEOUT:
        await safe_rollback(session)
        return False
    return True
