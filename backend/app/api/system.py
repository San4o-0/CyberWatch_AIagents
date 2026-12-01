from typing import Any

from fastapi import APIRouter
from sqlalchemy import text

from app.db.session import engine

router = APIRouter(tags=["system"])


async def _database_status() -> str:
    try:
        async with engine.connect() as connection:
            await connection.execute(text("SELECT 1"))
    except Exception:
        return "unavailable"
    return "ok"


@router.get("/health")
async def health() -> dict[str, Any]:
    return {
        "database": await _database_status(),
        "mcp_servers": "unknown",
        "model": "unknown",
        "service_limits": "unknown",
    }


@router.get("/metrics")
async def metrics() -> dict[str, Any]:
    return {}
