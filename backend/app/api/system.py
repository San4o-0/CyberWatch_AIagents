from typing import Any

from fastapi import APIRouter
from sqlalchemy import text

from app.config import settings
from app.db.session import engine
from app.mcp_client.client import mcp_hub
from app.mcp_client.snapshot import snapshot_captured_at
from app.observability import metrics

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
        "status": "ok",
        "version": settings.app_version,
        "database": await _database_status(),
        "mcp_servers": mcp_hub.status,
        "data_mode": "snapshot" if settings.data_snapshot_path else "live",
        "snapshot_captured_at": snapshot_captured_at(),
        "model": "configured" if settings.model_enabled else "unavailable",
        "service_limits": {
            "user_requests_per_hour": settings.user_rate_limit_per_hour,
            "agent_tool_calls": settings.agent_max_tool_calls,
            "agent_model_steps": settings.agent_max_model_steps,
            "agent_timeout_s": settings.agent_request_timeout_s,
            "agent_max_cost_usd": settings.agent_max_cost_usd,
        },
    }


@router.get("/metrics")
async def metrics_endpoint() -> dict[str, Any]:
    return metrics.snapshot()
