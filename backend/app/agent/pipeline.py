from __future__ import annotations

from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.collection import ToolCaller, collect_url
from app.agent.explanation import template_report
from app.analysis.risk_score import risk_score
from app.db.session import SessionLocal
from app.mcp_client.client import McpHub, mcp_hub
from app.schemas.chat import Report


async def check_url_without_ai(
    url: str,
    *,
    hub: McpHub | None = None,
    session: AsyncSession | None = None,
) -> Report:
    if session is None:
        async with SessionLocal() as own_session:
            return await check_url_without_ai(url, hub=hub, session=own_session)
    collected = await collect_url(url, ToolCaller(hub or mcp_hub, session))
    risk = risk_score(
        collected.signals,
        collected.sources_answered,
        collected.sources_failed,
    )
    return template_report(risk, kind=collected.kind, warnings=collected.warnings)
