from __future__ import annotations

import asyncio
import uuid
from collections.abc import Callable
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.model import ModelClient, model_client, to_plain_text
from app.analysis.abuse import contains_profanity
from app.analysis.masking import hash_target
from app.config import settings
from app.db.models import LabScan
from app.enums import RiskLevel, RunStatus
from app.lab.findings import group_alerts, lab_context, lab_template
from app.lab.targets import validate_target
from app.lab.zap import ZapClient, ZapError
from app.observability.logging import trace_id_var
from app.schemas.lab import LabAlert, LabReport, LabResponse


class LabError(Exception):
    pass


# Active-scan rules that find real vulnerabilities (not header hygiene, which passive scan
# already reports): SQL injection, XSS, traversal, file inclusion, command/code/template
# injection, XXE, CRLF, open redirect, Log4Shell. IDs from ZAP 2.17 `ascan/view/scanners`.
FOCUSED_SCANNERS = [
    "40018",
    "40019",
    "40020",
    "40021",
    "40022",
    "40027",  # SQL injection
    "40012",
    "40014",
    "40026",  # cross-site scripting
    "6",
    "7",  # path traversal, remote file inclusion
    "90019",
    "90020",
    "90035",  # code, OS command, template injection
    "90023",
    "40003",
    "20019",
    "40043",  # XXE, CRLF, open redirect, Log4Shell
]
POLICY_NAME = "cyberwatch-focused"
# Static files cannot be injected into; attacking them only burns the time budget.
STATIC_FILES = r".*\.(js|css|png|jpe?g|gif|svg|ico|woff2?|ttf|map|mp3|mp4|webp)(\?.*)?$"
# A busy ZAP (GC pause, a headless browser starting for DOM XSS) can miss one status request
# while the scan itself keeps running; the request is retried before the scan is given up.
ZAP_REQUEST_TIMEOUT_S = 30.0
POLL_RETRY_S = 5.0
POLL_MAX_FAILURES = 6


class LabRunner:
    def __init__(
        self,
        zap_factory: Callable[[], ZapClient] | None = None,
        model: ModelClient | None = None,
    ) -> None:
        self.zap_factory = zap_factory or (
            lambda: ZapClient(
                settings.zap_api_url, settings.zap_api_key, timeout_s=ZAP_REQUEST_TIMEOUT_S
            )
        )
        self.model = model or model_client

    async def _crawl(
        self, zap: ZapClient, target: str, deadline: float, warnings: list[str]
    ) -> None:
        loop = asyncio.get_running_loop()
        budget = settings.lab_scan_timeout_s
        spider_id = await zap.start_spider(target)
        if not await _poll(
            zap.spider_status, spider_id, min(loop.time() + budget * 0.15, deadline)
        ):
            warnings.append("ZAP spider не завершився вчасно")
        try:
            await zap.start_ajax_spider(target, max(1, int(budget * 0.3 // 60)))
            ajax_deadline = min(loop.time() + budget * 0.35, deadline)
            while loop.time() < ajax_deadline:
                if not await zap.ajax_spider_running():
                    break
                await asyncio.sleep(2)
            await zap.stop_ajax_spider()
        except ZapError:
            warnings.append(
                "AJAX spider недоступний: сторінки, які будує JavaScript, могли не потрапити в скан"
            )

    async def _explain(self, context: dict[str, Any]) -> tuple[str, str]:
        if self.model.available:
            try:
                async with asyncio.timeout(20):
                    turn = await self.model.lab_explain("Поясни результати цього скану.", context)
            except TimeoutError:
                turn = None
            reply = to_plain_text(turn.content or "") if turn else ""
            if reply and not contains_profanity(reply):
                return reply, "model"
        return lab_template(context), "template"

    async def run(self, session: AsyncSession, user_id: uuid.UUID, target: str) -> LabResponse:
        normalized = validate_target(target)
        zap = self.zap_factory()
        warnings: list[str] = []
        try:
            await zap.version()
        except ZapError as exc:
            raise LabError("ZAP недоступний. Запустіть lab-профіль Docker Compose.") from exc
        # Each scan starts from a clean site tree; the policy and exclusions are re-applied
        # below. The API guard allows one scan per user and target at a time, which is what
        # the lab is sized for: a second concurrent scan would share this session.
        try:
            await zap.new_session()
        except ZapError:
            warnings.append(
                "ZAP не відкрив нову сесію: у звіт могли потрапити знахідки попередніх "
                "сканів цієї адреси"
            )

        loop = asyncio.get_running_loop()
        deadline = loop.time() + settings.lab_scan_timeout_s
        try:
            await zap.ensure_policy(POLICY_NAME, FOCUSED_SCANNERS)
            await zap.exclude_from_active_scan(STATIC_FILES)
            await self._crawl(zap, normalized, deadline, warnings)
            remaining = max(60, int(deadline - loop.time()))
            await zap.set_active_limits(max(1, remaining // 60), threads=4)
            active_id = await zap.start_active(normalized, POLICY_NAME)
            active_done = await _poll(zap.active_status, active_id, deadline)
            if not active_done:
                warnings.append("ZAP active scan не завершився вчасно; результати часткові")
            raw_alerts = await zap.alerts(normalized)
        except ZapError as exc:
            raise LabError(f"ZAP помилка: {exc}") from exc

        mapped = [_map_alert(item) for item in raw_alerts]
        grouped = [_from_group(item) for item in group_alerts([a.model_dump() for a in mapped])]
        risk = _risk_level(grouped)
        counts: dict[str, int] = {}
        for alert in grouped:
            counts[alert.risk] = counts.get(alert.risk, 0) + 1
        status = RunStatus.COMPLETED if active_done and not warnings else RunStatus.PARTIAL
        context = lab_context(
            normalized, status.value, risk.value, [a.model_dump() for a in grouped]
        )
        explanation, explained_by = await self._explain(context)
        report = LabReport(
            target=normalized,
            risk_level=risk,
            summary=_summary(grouped, len(mapped), status),
            alerts=grouped[:200],
            counts=counts,
            total_alerts=len(mapped),
            explanation=explanation,
            explanation_by=explained_by,
            limitations=(
                "Це активний скан ZAP з фокусом на справжніх вразливостях (SQL injection, XSS, "
                "traversal, injection-атаки). Запускайте його лише для систем, на які маєте "
                "дозвіл. ZAP може давати хибні спрацювання; результати не гарантують повного "
                "покриття."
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
    """True once the scan reports 100 % before the deadline. A failed status request is
    retried (see POLL_MAX_FAILURES): the scan keeps running inside ZAP meanwhile."""
    loop = asyncio.get_running_loop()
    failures = 0
    while loop.time() < deadline:
        try:
            status = await status_fn(scan_id)
        except ZapError:
            failures += 1
            if failures >= POLL_MAX_FAILURES:
                raise
            await asyncio.sleep(POLL_RETRY_S)
            continue
        failures = 0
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


def _from_group(item: dict[str, Any]) -> LabAlert:
    return LabAlert(
        plugin_id=item.get("plugin_id"),
        name=item["name"],
        risk=item["risk"],
        confidence=item.get("confidence"),
        url=(item.get("urls") or [None])[0],
        urls=item.get("urls") or [],
        parameter=", ".join(item.get("parameters") or []) or None,
        description=item.get("description") or None,
        solution=item.get("solution") or None,
        cwe_id=item.get("cwe_id"),
        count=item.get("count") or 1,
    )


def _summary(alerts: list[LabAlert], total: int, status: RunStatus) -> str:
    high = sum(1 for alert in alerts if alert.risk.lower() == "high")
    medium = sum(1 for alert in alerts if alert.risk.lower() == "medium")
    low = sum(1 for alert in alerts if alert.risk.lower() == "low")
    prefix = "Частковий" if status is RunStatus.PARTIAL else "Завершений"
    return (
        f"{prefix} lab-скан ZAP. Знайдено {len(alerts)} типів проблем ({total} сповіщень): "
        f"{high} high, {medium} medium, {low} low. Це автоматичний скан, а не повний pentest."
    )
