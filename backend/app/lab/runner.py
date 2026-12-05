from __future__ import annotations

import asyncio
import uuid
from collections.abc import Callable
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.analysis.masking import hash_target
from app.config import settings
from app.db.models import LabScan
from app.enums import RiskLevel, RunStatus
from app.lab.targets import validate_target
from app.lab.zap import ZapClient, ZapError
from app.observability.logging import trace_id_var
from app.schemas.lab import LabAlert, LabReport, LabResponse


class LabError(Exception):
    pass


class LabRunner:
    def __init__(self, zap_factory: Callable[[], ZapClient] | None = None) -> None:
        self.zap_factory = zap_factory or (
            lambda: ZapClient(settings.zap_api_url, settings.zap_api_key)
        )

    async def run(self, session: AsyncSession, user_id: uuid.UUID, target: str) -> LabResponse:
        normalized = validate_target(target)
        zap = self.zap_factory()
        warnings: list[str] = []
        try:
            await zap.version()
        except ZapError as exc:
            raise LabError("ZAP недоступний. Запустіть lab-профіль Docker Compose.") from exc

        loop = asyncio.get_running_loop()
        deadline = loop.time() + settings.lab_scan_timeout_s
        try:
            spider_id = await zap.start_spider(normalized)
            spider_done = await _poll(
                zap.spider_status,
                spider_id,
                min(loop.time() + settings.lab_scan_timeout_s / 3, deadline),
            )
            if not spider_done:
                warnings.append("ZAP spider не завершився вчасно")

            active_id = await zap.start_active(normalized)
            active_done = await _poll(zap.active_status, active_id, deadline)
            if not active_done:
                warnings.append("ZAP active scan не завершився вчасно; результати часткові")
            alerts = await zap.alerts(normalized)
        except ZapError as exc:
            raise LabError(f"ZAP помилка: {exc}") from exc

        mapped = [_map_alert(item) for item in alerts]
        risk = _risk_level(mapped)
        counts: dict[str, int] = {}
        for alert in mapped:
            counts[alert.risk] = counts.get(alert.risk, 0) + 1
        status = RunStatus.COMPLETED if active_done and spider_done else RunStatus.PARTIAL
        report = LabReport(
            target=normalized,
            risk_level=risk,
            summary=_summary(mapped, status),
            alerts=mapped[:200],
            counts=counts,
            limitations=(
                "Це активний скан ZAP лише для локального навчального стенда. "
                "Він не призначений для публічних сайтів. ZAP може давати хибні "
                "спрацювання; результати не гарантують повного покриття."
            ),
            sources=["ZAP"],
        )
        scan = LabScan(
            user_id=user_id,
            target_display=normalized,
            target_hash=hash_target(normalized),
            risk_level=risk.value,
            status=status.value,
            report=report.model_dump(mode="json"),
        )
        session.add(scan)
        await session.commit()
        await session.refresh(scan)
        trace_id = trace_id_var.get()
        if not trace_id or trace_id == "-":
            trace_id = uuid.uuid4().hex
        return LabResponse(
            scan_id=scan.id,
            status=status,
            target_display=normalized,
            report=report,
            warnings=warnings,
            trace_id=trace_id,
        )


async def _poll(
    status_fn: Any,
    scan_id: str,
    deadline: float,
) -> bool:
    loop = asyncio.get_running_loop()
    while loop.time() < deadline:
        status = await status_fn(scan_id)
        if status >= 100:
            return True
        await asyncio.sleep(2)
    return False


def _map_alert(item: dict[str, Any]) -> LabAlert:
    return LabAlert(
        plugin_id=str(item.get("pluginId")) if item.get("pluginId") is not None else None,
        name=str(item.get("name") or item.get("alert") or "ZAP alert"),
        risk=str(item.get("risk") or "Informational"),
        confidence=str(item.get("confidence")) if item.get("confidence") is not None else None,
        url=str(item.get("url")) if item.get("url") is not None else None,
        parameter=str(item.get("param")) if item.get("param") is not None else None,
        description=str(item.get("description")) if item.get("description") is not None else None,
        solution=str(item.get("solution")) if item.get("solution") is not None else None,
        cwe_id=str(item.get("cweid")) if item.get("cweid") is not None else None,
        wasc_id=str(item.get("wascid")) if item.get("wascid") is not None else None,
    )


def _risk_level(alerts: list[LabAlert]) -> RiskLevel:
    risks = {alert.risk.lower() for alert in alerts}
    if "high" in risks:
        return RiskLevel.HIGH
    if "medium" in risks:
        return RiskLevel.MEDIUM
    if "low" in risks:
        return RiskLevel.LOW
    return RiskLevel.UNKNOWN


def _summary(alerts: list[LabAlert], status: RunStatus) -> str:
    high = sum(1 for alert in alerts if alert.risk.lower() == "high")
    medium = sum(1 for alert in alerts if alert.risk.lower() == "medium")
    prefix = "Частковий" if status is RunStatus.PARTIAL else "Завершений"
    return (
        f"{prefix} lab-скан ZAP. Знайдено {len(alerts)} сповіщень: "
        f"{high} high, {medium} medium. Це навчальний стенд, не публічний pentest."
    )
