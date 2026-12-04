from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.collection import ToolCaller
from app.agent.signals import (
    lookalike_signals,
    rdap_signals,
    urlscan_result_signals,
    urlscan_search_signals,
    vt_domain_signals,
    vt_url_signals,
)
from app.analysis.masking import hash_target
from app.analysis.normalize_url import InvalidUrlError, normalize_url
from app.analysis.risk_score import Impact, RiskResult, RiskSignal, risk_score
from app.analysis.ssrf_guard import host_is_public, is_forbidden_target
from app.audit.dns import build_dns_checks
from app.audit.headers import build_header_checks
from app.audit.tls import build_tls_checks
from app.config import settings
from app.db.models import SiteAudit
from app.enums import RiskLevel, RunStatus
from app.mcp_client.client import McpHub, ToolResult, mcp_hub
from app.observability.logging import trace_id_var
from app.schemas.audit import AuditCheck, AuditReport, AuditResponse, CheckStatus

TRACKER_DOMAINS = frozenset(
    {
        "google-analytics.com",
        "googletagmanager.com",
        "doubleclick.net",
        "facebook.net",
        "facebook.com",
        "hotjar.com",
        "segment.com",
        "mixpanel.com",
        "sentry.io",
        "clarity.ms",
        "yandex.ru",
        "mc.yandex.ru",
    }
)

ERROR_TEXT = {
    "rate_limited": "перевищено ліміт запитів",
    "unavailable": "сервіс недоступний",
    "timeout": "тайм-аут",
    "not_found": "даних не знайдено",
    "invalid_input": "некоректні дані",
}


class AuditRefusedError(ValueError):
    pass


class AuditRunner:
    def __init__(self, hub: McpHub | None = None) -> None:
        self.hub = hub or mcp_hub

    async def run(
        self,
        session: AsyncSession,
        user_id: uuid.UUID,
        url: str,
        *,
        allow_urlscan: bool = False,
    ) -> AuditResponse:
        normalized = await _ensure_public_url(url)
        domain = normalized.registrable_domain or normalized.host
        caller = ToolCaller(self.hub, session)
        answered: list[str] = []
        failed: list[str] = []
        warnings: list[str] = []

        def record(tool: str, label: str, result: ToolResult) -> dict[str, Any]:
            if not result.ok:
                failed.append(label)
                warnings.append(
                    f"{label}: {ERROR_TEXT.get(result.error_code or '', result.error_code or '')}"
                )
                return {}
            data = result.data or {}
            if data.get("found") is True or (
                tool == "urlscan_result" and data.get("ready") is True
            ):
                answered.append(label)
            else:
                warnings.append(f"{label}: збережених даних не знайдено")
            return data

        url_data = record(
            "vt_url_report",
            "VirusTotal",
            await caller.call("vt_url_report", {"url": normalized.url}),
        )
        scan_search = record(
            "urlscan_search",
            "URLScan",
            await caller.call("urlscan_search", {"query": domain}),
        )
        scan_data: dict[str, Any] = {}
        results = scan_search.get("results")
        if isinstance(results, list):
            for item in results:
                if isinstance(item, dict) and item.get("uuid"):
                    scan_data = record(
                        "urlscan_result",
                        "URLScan",
                        await caller.call("urlscan_result", {"uuid": str(item["uuid"])}),
                    )
                    break

        if not scan_data and allow_urlscan:
            submitted = await caller.call(
                "urlscan_submit",
                {"url": normalized.url, "visibility": "unlisted"},
            )
            if not submitted.ok:
                failed.append("URLScan")
                warnings.append(
                    "URLScan: "
                    + ERROR_TEXT.get(submitted.error_code or "", submitted.error_code or "")
                )
            else:
                scan_uuid = str((submitted.data or {}).get("uuid") or "")
                polled = await _poll_urlscan(self.hub, scan_uuid) if scan_uuid else None
                scan_data = polled or {}
                if scan_data:
                    answered.append("URLScan")
                else:
                    warnings.append("URLScan: сканування не встигло повернути результат")

        domain_data = record(
            "vt_domain_report",
            "VirusTotal",
            await caller.call("vt_domain_report", {"domain": domain}),
        )
        rdap_data = record(
            "domain_rdap",
            "RDAP",
            await caller.call("domain_rdap", {"domain": domain}),
        )
        dns_data = record(
            "domain_dns",
            "DNS",
            await caller.call("domain_dns", {"domain": domain}),
        )
        txt_data = record(
            "domain_txt",
            "DNS",
            await caller.call("domain_txt", {"domain": domain}),
        )

        security = scan_data.get("security")
        if not isinstance(security, dict):
            security = {}
        checks: list[AuditCheck] = []
        certificate = domain_data.get("last_https_certificate")
        checks.extend(
            build_tls_checks(
                normalized.scheme, certificate if isinstance(certificate, dict) else None
            )
        )
        checks.extend(build_header_checks(security))
        checks.extend(build_dns_checks({**dns_data, **txt_data}))
        checks.extend(_domain_checks(domain_data, rdap_data))
        checks.extend(_reputation_checks(url_data, scan_search, scan_data))
        checks.extend(_privacy_checks(normalized.host, scan_data))

        signals = [
            *vt_url_signals(url_data),
            *urlscan_search_signals(scan_search),
            *urlscan_result_signals(scan_data),
            *vt_domain_signals(domain_data),
            *rdap_signals(rdap_data),
            *lookalike_signals(normalized.host),
        ]
        signals.extend(_audit_signals(checks))
        result = risk_score(signals, answered, failed)
        report = _report(
            risk=result,
            checks=checks,
            scan_data=scan_data,
            answered=answered,
            failed=failed,
            warnings=warnings,
        )
        status = _status(result, answered, failed, security)
        if status is RunStatus.PARTIAL and not warnings:
            warnings.append("Частина пасивних джерел не дала повних даних")

        audit = SiteAudit(
            user_id=user_id,
            target_display=normalized.url,
            target_hash=hash_target(normalized.url),
            risk_level=result.level.value,
            status=status.value,
            report=report.model_dump(mode="json"),
            sources=report.sources,
        )
        session.add(audit)
        await session.commit()
        await session.refresh(audit)
        trace_id = trace_id_var.get()
        if not trace_id or trace_id == "-":
            trace_id = uuid.uuid4().hex
        return AuditResponse(
            audit_id=audit.id,
            status=status,
            target_display=audit.target_display,
            report=report,
            warnings=list(dict.fromkeys(warnings)),
            trace_id=trace_id,
            scan_result=scan_data or None,
        )


async def _ensure_public_url(value: str) -> Any:
    try:
        normalized = normalize_url(value)
    except InvalidUrlError as exc:
        raise AuditRefusedError(str(exc)) from exc
    if is_forbidden_target(normalized.scheme, normalized.host):
        raise AuditRefusedError("Внутрішні та службові адреси заборонені")
    public = await host_is_public(normalized.host)
    if public is False:
        raise AuditRefusedError("Адреса вказує на внутрішню або приватну мережу")
    return normalized


def _check(
    check_id: str,
    category: str,
    title: str,
    status: CheckStatus,
    details: str,
    source: str,
) -> AuditCheck:
    return AuditCheck(
        id=check_id,
        category=category,
        title=title,
        status=status,
        details=details,
        source=source,
    )


def _domain_checks(domain_data: dict[str, Any], rdap_data: dict[str, Any]) -> list[AuditCheck]:
    registered = rdap_data.get("registered_at") or domain_data.get("creation_date")
    parsed = _parse_datetime(registered)
    checks: list[AuditCheck] = []
    if parsed is None:
        checks.append(
            _check(
                "domain_age",
                "domain",
                "Вік домену",
                "unknown",
                "Дата реєстрації недоступна.",
                "domain-mcp",
            )
        )
    else:
        days = max(0, (datetime.now(UTC) - parsed).days)
        if days < 30:
            checks.append(
                _check(
                    "domain_age",
                    "domain",
                    "Вік домену",
                    "warn",
                    f"Домен зареєстровано {days} днів тому — типова ознака свіжого фішингу.",
                    "domain-mcp",
                )
            )
        else:
            checks.append(
                _check(
                    "domain_age",
                    "domain",
                    "Вік домену",
                    "pass",
                    f"Домен віком {days} днів.",
                    "domain-mcp",
                )
            )
    return checks


def _reputation_checks(
    url_data: dict[str, Any],
    scan_search: dict[str, Any],
    scan_data: dict[str, Any],
) -> list[AuditCheck]:
    checks: list[AuditCheck] = []
    if url_data.get("found") is not True:
        checks.append(
            _check(
                "vt_reputation",
                "reputation",
                "VirusTotal URL",
                "unknown",
                "VirusTotal не має звіту для цього URL.",
                "VirusTotal",
            )
        )
    else:
        malicious = int(url_data.get("malicious") or 0)
        if malicious >= 3:
            checks.append(
                _check(
                    "vt_reputation",
                    "reputation",
                    "VirusTotal URL",
                    "fail",
                    f"VirusTotal: {malicious} рушіїв позначили URL шкідливим.",
                    "VirusTotal",
                )
            )
        elif malicious or int(url_data.get("suspicious") or 0):
            checks.append(
                _check(
                    "vt_reputation",
                    "reputation",
                    "VirusTotal URL",
                    "warn",
                    "VirusTotal має підозрілі спрацювання для URL.",
                    "VirusTotal",
                )
            )
        else:
            checks.append(
                _check(
                    "vt_reputation",
                    "reputation",
                    "VirusTotal URL",
                    "pass",
                    "VirusTotal не має спрацювань для URL.",
                    "VirusTotal",
                )
            )

    if scan_data.get("malicious") is True:
        checks.append(
            _check(
                "urlscan_verdict",
                "reputation",
                "URLScan",
                "fail",
                "URLScan позначив сторінку як шкідливу.",
                "URLScan",
            )
        )
    elif scan_search.get("found") is True:
        checks.append(
            _check(
                "urlscan_verdict",
                "reputation",
                "URLScan",
                "pass",
                "URLScan не знайшов шкідливого вердикту.",
                "URLScan",
            )
        )
    else:
        checks.append(
            _check(
                "urlscan_verdict",
                "reputation",
                "URLScan",
                "unknown",
                "Для домену немає збереженого скану URLScan.",
                "URLScan",
            )
        )
    return checks


def _privacy_checks(host: str, scan_data: dict[str, Any]) -> list[AuditCheck]:
    checks: list[AuditCheck] = []
    domains = [str(item).lower() for item in scan_data.get("domains") or [] if item]
    third_party = [item for item in domains if item != host and not item.endswith(f".{host}")]
    trackers = sorted(
        {
            item
            for item in third_party
            if any(item == suffix or item.endswith(f".{suffix}") for suffix in TRACKER_DOMAINS)
        }
    )
    if trackers:
        checks.append(
            _check(
                "third_party_trackers",
                "privacy",
                "Трекери",
                "warn",
                "Знайдено сторонні аналітичні/рекламні домени: " + ", ".join(trackers[:10]) + ".",
                "URLScan",
            )
        )
    elif third_party:
        checks.append(
            _check(
                "third_party_trackers",
                "privacy",
                "Треті сторони",
                "pass",
                f"Знайдено {len(third_party)} сторонніх доменів, відомих трекерів серед них немає.",
                "URLScan",
            )
        )
    else:
        checks.append(
            _check(
                "third_party_trackers",
                "privacy",
                "Треті сторони",
                "unknown",
                "URLScan не повернув список сторонніх доменів.",
                "URLScan",
            )
        )
    return checks


def _audit_signals(checks: list[AuditCheck]) -> list[RiskSignal]:
    mapping = {
        "hsts": Impact.LOW,
        "csp": Impact.LOW,
        "frame_options": Impact.LOW,
        "content_type_options": Impact.LOW,
        "referrer_policy": Impact.LOW,
        "permissions_policy": Impact.LOW,
        "cookies": Impact.MEDIUM,
        "server_banner": Impact.LOW,
        "cors": Impact.MEDIUM,
        "spf": Impact.LOW,
        "dmarc": Impact.LOW,
        "dnssec": Impact.LOW,
        "mx": Impact.LOW,
        "https": Impact.MEDIUM,
        "certificate": Impact.MEDIUM,
        "domain_age": Impact.MEDIUM,
        "third_party_trackers": Impact.LOW,
    }
    signals: list[RiskSignal] = []
    for check in checks:
        if check.status not in {"fail", "warn"}:
            continue
        impact = mapping.get(check.id)
        if impact is None:
            continue
        if check.status == "warn" and check.id in {"certificate", "cookies", "cors"}:
            impact = Impact.LOW
        signals.append(
            RiskSignal(
                signal_id=f"audit_{check.id}",
                source=check.source,
                impact=impact,
                value={"status": check.status, "details": check.details},
            )
        )
    return signals


def _report(
    *,
    risk: RiskResult,
    checks: list[AuditCheck],
    scan_data: dict[str, Any],
    answered: list[str],
    failed: list[str],
    warnings: list[str],
) -> AuditReport:
    privacy: list[str] = []
    domains = [str(item) for item in scan_data.get("domains") or []][:10]
    ips = [str(item) for item in scan_data.get("ips") or []][:8]
    if domains:
        privacy.append("Сторонні домени з URLScan: " + ", ".join(domains))
    if ips:
        privacy.append("IP-адреси запитів: " + ", ".join(ips))
    privacy.extend(
        [
            "DNS-резолвер бачить, які домени ви запитуєте; провайдер бачить IP, SNI "
            "та обсяг трафіку.",
            "HTTPS приховує вміст, але не завжди приховує hostname; CDN/WAF бачить запити.",
            "Треті скрипти можуть бачити IP, referrer і cookies; "
            "обмежуйте їх CSP і блокувальниками.",
        ]
    )
    potential_inputs: list[str] = []
    for value in scan_data.get("urls") or []:
        text = str(value)
        if "?" in text and "=" in text:
            potential_inputs.append(text)
    potential_inputs = list(dict.fromkeys(potential_inputs))[:10]

    failures = [check for check in checks if check.status == "fail"]
    warnings_checks = [check for check in checks if check.status == "warn"]
    if risk.level is RiskLevel.HIGH:
        summary = (
            "Виявлено серйозні проблеми безпеки або репутації. "
            "Не вводьте дані без додаткової перевірки."
        )
    elif risk.level is RiskLevel.MEDIUM:
        summary = "Є помітні прогалини в захисті. Виправте критичні пункти й повторіть аудит."
    elif risk.level is RiskLevel.LOW:
        summary = (
            "Базові пасивні перевірки не знайшли критичних проблем. "
            "Це не гарантує відсутності вразливостей."
        )
    else:
        summary = "Недостатньо даних для висновку. Аудит не підтверджує безпеку сайту."

    recommendations: list[str] = []
    if any(check.id == "hsts" and check.status == "fail" for check in checks):
        recommendations.append("Увімкніть HSTS із max-age не менше 6–12 місяців.")
    if any(check.id == "csp" and check.status in {"fail", "warn"} for check in checks):
        recommendations.append("Налаштуйте Content-Security-Policy без unsafe-inline/unsafe-eval.")
    if any(check.id == "cookies" and check.status == "fail" for check in checks):
        recommendations.append("Додайте Secure, HttpOnly і SameSite до чутливих cookies.")
    if any(check.id == "dmarc" and check.status == "warn" for check in checks):
        recommendations.append("Додайте DMARC-запис із політикою quarantine/reject.")
    if any(check.id == "dnssec" and check.status == "warn" for check in checks):
        recommendations.append("Увімкніть DNSSEC у реєстратора та DNS-провайдера.")
    if any(check.id == "cors" and check.status == "fail" for check in checks):
        recommendations.append("Не поєднуйте Access-Control-Allow-Origin: * з credentials.")
    if any(check.id == "server_banner" and check.status == "warn" for check in checks):
        recommendations.append("Приберіть версії серверного ПЗ із Server/X-Powered-By.")
    if failures or warnings_checks:
        recommendations.append(
            "Перевірте форми та параметри вручну в авторизованому тестовому середовищі."
        )
    recommendations.append(
        "Проведіть окремий авторизований pentest для перевірки SQLi/XSS/авторизації."
    )
    recommendations = list(dict.fromkeys(recommendations))[:8]

    limitations = (
        "Це пасивний аудит за відкритими метаданими URLScan, VirusTotal, RDAP і DNS. "
        "Він не надсилає SQLi/XSS payloads, не перевіряє авторизацію, не робить port scan "
        "і не підтверджує вразливості. Дані URLScan можуть бути застарілими; відсутність "
        "проблем у звіті не означає, що сайт безпечний."
    )
    if warnings:
        limitations += " Попередження: " + "; ".join(warnings[:5]) + "."
    return AuditReport(
        risk_level=risk.level,
        summary=summary,
        checks=checks,
        privacy=privacy,
        potential_inputs=potential_inputs,
        recommendations=recommendations,
        limitations=limitations,
        sources=list(dict.fromkeys(answered)),
    )


def _status(
    risk: RiskResult,
    answered: list[str],
    failed: list[str],
    security: dict[str, Any],
) -> RunStatus:
    if not answered and not security:
        return RunStatus.PARTIAL
    if failed:
        return RunStatus.PARTIAL
    if not security:
        return RunStatus.PARTIAL
    return RunStatus.COMPLETED


def _parse_datetime(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = f"{text[:-1]}+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


async def _poll_urlscan(hub: McpHub, scan_uuid: str) -> dict[str, Any] | None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + settings.urlscan_poll_timeout_s
    last_data: dict[str, Any] | None = None
    while loop.time() < deadline:
        result = await hub.call("urlscan_result", {"uuid": scan_uuid})
        if result.ok and result.data is not None:
            last_data = result.data
            if result.data.get("ready") is True:
                return result.data
        await asyncio.sleep(2)
    return last_data
