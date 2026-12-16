from __future__ import annotations

import asyncio
import json
import time
import uuid
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from email_validator import EmailNotValidError, validate_email
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.consent import propose_action
from app.agent.registry import TOOLS
from app.agent.signals import (
    dns_exists,
    dns_signals,
    domain_shape_signals,
    email_domain_signals,
    hibp_signals,
    lookalike_signals,
    message_signals,
    rdap_signals,
    urlscan_result_signals,
    urlscan_search_signals,
    username_signals,
    vt_domain_signals,
    vt_url_signals,
)
from app.analysis.domains import registrable_domain
from app.analysis.extract_links import MAX_LINKS_PER_MESSAGE, extract_links
from app.analysis.masking import hash_target, mask_email, mask_emails_in_text
from app.analysis.message_cues import detect_cues
from app.analysis.normalize_url import InvalidUrlError, normalize_url
from app.analysis.risk_score import RiskSignal
from app.analysis.ssrf_guard import host_is_public, is_forbidden_target
from app.config import settings
from app.db.models import PendingAction
from app.enums import CheckKind, RunStatus
from app.mcp_client.client import McpHub, ToolResult
from app.services.cache import cache_key, get_cached, put_cached
from mcp_servers.common.errors import ToolError
from mcp_servers.common.validation import normalize_username
from mcp_servers.username.filtering import filter_username_payload

MESSAGE_BUDGET_WARNING = (
    "Ліміт перевірок на запит вичерпано: частину посилань перевірено не повністю"
)

ERROR_TEXT = {
    "rate_limited": "перевищено ліміт запитів",
    "unavailable": "сервіс недоступний",
    "not_configured": "сервіс не підключено (немає ключа API)",
    "timeout": "тайм-аут",
    "not_found": "даних не знайдено",
    "invalid_input": "некоректні дані",
    "budget_exceeded": "вичерпано ліміт перевірок на запит",
}


class RefusedError(ValueError):
    pass


class InvalidTargetError(ValueError):
    pass


@dataclass(frozen=True)
class ConsentProposal:
    tool: str
    args: dict[str, Any]
    target_display: str


@dataclass(frozen=True)
class ToolInvocation:
    tool: str
    args: dict[str, Any]
    result: ToolResult


@dataclass
class Collected:
    kind: CheckKind
    target_display: str
    target_hash: str
    signals: list[RiskSignal] = field(default_factory=list)
    sources_answered: list[str] = field(default_factory=list)
    sources_failed: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    consents: list[ConsentProposal] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)
    message_text: str | None = None
    status: RunStatus = RunStatus.COMPLETED


def _unique(values: list[str]) -> list[str]:
    return list(dict.fromkeys(value for value in values if value))


def _error_text(result: ToolResult) -> str:
    code = result.error_code or "unavailable"
    return ERROR_TEXT.get(code, code)


def masked_args(tool: str, args: dict[str, Any]) -> dict[str, Any]:
    if tool == "hibp_breaches":
        return {"email": "***"}
    return {key: value for key, value in args.items() if key != "email"}


class ToolCaller:
    def __init__(
        self,
        hub: McpHub,
        session: AsyncSession | None,
        *,
        max_calls: int | None = None,
        deadline: float | None = None,
    ) -> None:
        self.hub = hub
        self.session = session
        self.max_calls = max_calls
        self.deadline = deadline
        self.limit_hit = False
        self.external_calls = 0
        self.actor = "code"
        self.invocations: list[ToolInvocation] = []
        self.trace: list[dict[str, Any]] = []
        self._seen: dict[tuple[str, str], ToolResult] = {}

    def _record(
        self,
        tool: str,
        args: dict[str, Any],
        result: ToolResult,
        *,
        cached: bool,
        started: float,
    ) -> None:
        self.invocations.append(ToolInvocation(tool=tool, args=args, result=result))
        self.trace.append(
            {
                "type": "tool",
                "tool": tool,
                "by": self.actor,
                "args": masked_args(tool, args),
                "ok": result.ok,
                "error": result.error_code,
                "cached": cached,
                "duration_ms": round((time.monotonic() - started) * 1000),
            }
        )

    def _limit_error(self) -> ToolResult | None:
        if self.max_calls is not None and self.external_calls >= self.max_calls:
            return ToolResult(
                ok=False,
                error_code="budget_exceeded",
                error_message="Вичерпано ліміт викликів інструментів на запит",
            )
        if self.deadline is not None and time.monotonic() >= self.deadline:
            return ToolResult(
                ok=False, error_code="timeout", error_message="Вичерпано час на запит"
            )
        return None

    async def _call_hub(self, tool: str, args: dict[str, Any]) -> ToolResult:
        if self.deadline is None:
            return await self.hub.call(tool, args)
        try:
            async with asyncio.timeout(max(self.deadline - time.monotonic(), 0.001)):
                return await self.hub.call(tool, args)
        except TimeoutError:
            self.limit_hit = True
            return ToolResult(
                ok=False, error_code="timeout", error_message="Вичерпано час на запит"
            )

    async def call(
        self,
        tool: str,
        args: dict[str, Any],
        *,
        cache_target: str | None = None,
    ) -> ToolResult:
        canonical = json.dumps(args, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        seen_key = (tool, canonical)
        if seen_key in self._seen:
            return self._seen[seen_key]

        started = time.monotonic()
        service = TOOLS[tool].server
        key = cache_key(f"{service}:{tool}", cache_target or canonical)
        # Snapshot answers are never cached, and the cache is never read in snapshot mode:
        # an edited fact must show up at once and must not leak into live results later.
        cache = None if settings.data_snapshot_path else self.session
        cached = await get_cached(cache, key) if cache is not None else None
        if cached is not None:
            result = ToolResult(ok=True, data={**cached, "cached": True})
            self._seen[seen_key] = result
            self._record(tool, args, result, cached=True, started=started)
            return result

        limit_error = self._limit_error()
        if limit_error is not None:
            self.limit_hit = True
            self._seen[seen_key] = limit_error
            self._record(tool, args, limit_error, cached=False, started=started)
            return limit_error

        result = await self._call_hub(tool, args)
        self.external_calls += 1
        if result.ok and result.data is not None and cache is not None and not result.snapshot_at:
            await put_cached(cache, key, result.data)
        self._seen[seen_key] = result
        self._record(tool, args, result, cached=False, started=started)
        return result


def snapshot_warning(captured_at: str) -> str:
    return (
        f"Оцінка за контрольованим знімком даних від {captured_at[:10]}, "
        "а не поточна перевірка сервісів."
    )


def record_source(
    result: ToolResult,
    *,
    label: str,
    answered: list[str],
    failed: list[str],
    warnings: list[str],
    definitive_negative: bool = False,
) -> dict[str, Any]:
    if result.snapshot_at:
        note = snapshot_warning(result.snapshot_at)
        if note not in warnings:
            warnings.append(note)
    if not result.ok:
        failed.append(label)
        warnings.append(f"{label}: {_error_text(result)}")
        return {}
    data = result.data or {}
    if data.get("found") is True or definitive_negative:
        answered.append(label)
    else:
        warnings.append(f"{label}: збережених даних не знайдено")
    return data


def _source(label: str, index: int | None = None) -> str:
    return f"{label} (посилання {index})" if index else label


async def _ensure_public_url(url: str) -> Any:
    try:
        normalized = normalize_url(url)
    except InvalidUrlError as exc:
        raise InvalidTargetError(str(exc)) from exc
    if is_forbidden_target(normalized.scheme, normalized.host):
        raise RefusedError("Внутрішні та службові адреси заборонені")
    public = await host_is_public(normalized.host)
    if public is False:
        raise RefusedError("Адреса вказує на внутрішню або приватну мережу")
    return normalized


async def collect_url(url: str, caller: ToolCaller) -> Collected:
    normalized = await _ensure_public_url(url)
    domain = normalized.registrable_domain or normalized.host
    collected = Collected(
        kind=CheckKind.URL,
        target_display=normalized.url,
        target_hash=hash_target(normalized.url),
    )

    url_report = await caller.call("vt_url_report", {"url": normalized.url})
    url_data = record_source(
        url_report,
        label="VirusTotal",
        answered=collected.sources_answered,
        failed=collected.sources_failed,
        warnings=collected.warnings,
    )
    collected.signals.extend(vt_url_signals(url_data))
    collected.evidence["vt_url_report"] = url_data

    scan_search = await caller.call("urlscan_search", {"query": domain})
    scan_data = record_source(
        scan_search,
        label="URLScan",
        answered=collected.sources_answered,
        failed=collected.sources_failed,
        warnings=collected.warnings,
    )
    collected.signals.extend(urlscan_search_signals(scan_data))
    collected.evidence["urlscan_search"] = scan_data

    domain_report = await caller.call("vt_domain_report", {"domain": domain})
    domain_data = record_source(
        domain_report,
        label="VirusTotal",
        answered=collected.sources_answered,
        failed=collected.sources_failed,
        warnings=collected.warnings,
    )
    collected.signals.extend(vt_domain_signals(domain_data))
    collected.evidence["vt_domain_report"] = domain_data

    rdap = await caller.call("domain_rdap", {"domain": domain})
    rdap_data = record_source(
        rdap,
        label="RDAP",
        answered=collected.sources_answered,
        failed=collected.sources_failed,
        warnings=collected.warnings,
    )
    collected.signals.extend(rdap_signals(rdap_data))
    collected.evidence["domain_rdap"] = rdap_data

    dns = await caller.call("domain_dns", {"domain": domain})
    dns_data = record_source(
        dns,
        label="DNS",
        answered=collected.sources_answered,
        failed=collected.sources_failed,
        warnings=collected.warnings,
        definitive_negative=dns.ok and dns_exists(dns.data or {}) is False,
    )
    collected.evidence["domain_dns"] = dns_data
    collected.signals.extend(dns_signals(dns_data))

    collected.signals.extend(lookalike_signals(normalized.host))
    collected.signals.extend(domain_shape_signals(normalized.host))

    if url_data.get("found") is not True:
        collected.consents.append(
            ConsentProposal(
                tool="vt_submit_url",
                args={"url": normalized.url},
                target_display=normalized.url,
            )
        )
    if scan_data.get("found") is not True:
        collected.consents.append(
            ConsentProposal(
                tool="urlscan_submit",
                args={"url": normalized.url, "visibility": "unlisted"},
                target_display=normalized.url,
            )
        )

    await drop_unconfigured_consents(collected, caller.hub)
    finish_status(collected)
    return collected


async def collect_domain(domain: str, caller: ToolCaller) -> Collected:
    normalized = await _ensure_public_url(f"https://{domain}")
    host = normalized.host
    registrable = registrable_domain(host) or host
    collected = Collected(
        kind=CheckKind.DOMAIN,
        target_display=host,
        target_hash=hash_target(host),
    )

    domain_report = await caller.call("vt_domain_report", {"domain": registrable})
    domain_data = record_source(
        domain_report,
        label="VirusTotal",
        answered=collected.sources_answered,
        failed=collected.sources_failed,
        warnings=collected.warnings,
    )
    collected.signals.extend(vt_domain_signals(domain_data))
    collected.evidence["vt_domain_report"] = domain_data

    rdap = await caller.call("domain_rdap", {"domain": registrable})
    rdap_data = record_source(
        rdap,
        label="RDAP",
        answered=collected.sources_answered,
        failed=collected.sources_failed,
        warnings=collected.warnings,
    )
    collected.signals.extend(rdap_signals(rdap_data))
    collected.evidence["domain_rdap"] = rdap_data

    dns = await caller.call("domain_dns", {"domain": registrable})
    dns_data = record_source(
        dns,
        label="DNS",
        answered=collected.sources_answered,
        failed=collected.sources_failed,
        warnings=collected.warnings,
        definitive_negative=dns.ok and dns_exists(dns.data or {}) is False,
    )
    collected.evidence["domain_dns"] = dns_data
    collected.signals.extend(dns_signals(dns_data))

    collected.signals.extend(lookalike_signals(host))
    collected.signals.extend(domain_shape_signals(host))
    finish_status(collected)
    return collected


def _normalize_email(value: str) -> str:
    try:
        return validate_email(value.strip(), check_deliverability=False).normalized
    except EmailNotValidError as exc:
        raise InvalidTargetError("Некоректна адреса пошти") from exc


async def collect_email(email: str, caller: ToolCaller) -> Collected:
    normalized = _normalize_email(email)
    email_hash = hash_target(normalized)
    collected = Collected(
        kind=CheckKind.EMAIL,
        target_display=mask_email(normalized),
        target_hash=email_hash,
    )

    result = await caller.call(
        "hibp_breaches",
        {"email": normalized},
        cache_target=email_hash,
    )
    source_label = "HIBP"
    if isinstance(result.data, dict) and result.data.get("source"):
        source_label = str(result.data["source"])
    data = record_source(
        result,
        label=source_label,
        answered=collected.sources_answered,
        failed=collected.sources_failed,
        warnings=collected.warnings,
        definitive_negative=True,
    )
    collected.signals.extend(hibp_signals(data))
    collected.evidence["hibp_breaches"] = data

    domain = normalized.rsplit("@", 1)[1].lower()
    dns = await caller.call("domain_dns", {"domain": domain})
    dns_data = dns.data if dns.ok and isinstance(dns.data, dict) else None
    if dns_data is not None and dns_exists(dns_data) is not None:
        collected.sources_answered.append("DNS")
    collected.signals.extend(email_domain_signals(domain, dns_data))
    finish_status(collected)
    return collected


def _normalize_username(value: str) -> str:
    try:
        return normalize_username(value)
    except ToolError as exc:
        raise InvalidTargetError(str(exc)) from exc


async def collect_username(username: str, caller: ToolCaller) -> Collected:
    normalized = _normalize_username(username)
    collected = Collected(
        kind=CheckKind.USERNAME,
        target_display=normalized,
        target_hash=hash_target(normalized.casefold()),
    )

    result = await caller.call(
        "username_search",
        {"username": normalized},
        cache_target=collected.target_hash,
    )
    data = filter_username_payload(result.data or {})
    if result.ok and data.get("inconclusive") is True:
        collected.sources_failed.append("Maigret")
        collected.warnings.append(
            "Maigret: перевірені сайти не дали однозначної відповіді "
            "(блокування, CAPTCHA або тайм-аут)"
        )
    else:
        data = record_source(
            result,
            label="Maigret",
            answered=collected.sources_answered,
            failed=collected.sources_failed,
            warnings=collected.warnings,
            definitive_negative=True,
        )
        collected.signals.extend(username_signals(data))
    collected.evidence["username_search"] = data
    finish_status(collected)
    return collected


async def collect_message(message: str, caller: ToolCaller) -> Collected:
    links = extract_links(message)
    cues = detect_cues(message)
    collected = Collected(
        kind=CheckKind.MESSAGE,
        # The forwarded text may quote someone's e-mail: it is masked in the history and the
        # report title the same way the chat message itself is.
        target_display=mask_emails_in_text(message.strip().replace("\n", " "))[:200],
        target_hash=hash_target(message),
        message_text=message,
    )
    collected.sources_answered.append("message_cues")
    collected.signals.extend(message_signals(cues))

    targets: list[tuple[int, Any]] = []
    for index, link in enumerate(links[:MAX_LINKS_PER_MESSAGE], start=1):
        try:
            normalized = await _ensure_public_url(link)
        except (InvalidTargetError, RefusedError) as exc:
            collected.warnings.append(f"Посилання {index} пропущено: {exc}")
            continue
        targets.append((index, normalized))
        collected.signals.extend(lookalike_signals(normalized.host))
        collected.signals.extend(domain_shape_signals(normalized.host))

    limit = caller.max_calls or settings.agent_max_tool_calls

    def has_budget() -> bool:
        if caller.external_calls < limit:
            return True
        if MESSAGE_BUDGET_WARNING not in collected.warnings:
            collected.warnings.append(MESSAGE_BUDGET_WARNING)
        return False

    async def record(tool: str, args: dict[str, Any], label: str, key: str) -> dict[str, Any]:
        data = record_source(
            await caller.call(tool, args),
            label=label,
            answered=collected.sources_answered,
            failed=collected.sources_failed,
            warnings=collected.warnings,
        )
        collected.evidence[key] = data
        return data

    for index, normalized in targets:
        if not has_budget():
            break
        data = await record(
            "vt_url_report",
            {"url": normalized.url},
            _source("VirusTotal", index),
            f"link_{index}_vt_url_report",
        )
        collected.signals.extend(vt_url_signals(data))

    scans: dict[str, dict[str, Any]] = {}
    for index, normalized in targets:
        domain = normalized.registrable_domain or normalized.host
        if domain not in scans:
            if not has_budget():
                break
            scans[domain] = await record(
                "urlscan_search",
                {"query": domain},
                _source("URLScan", index),
                f"link_{index}_urlscan_search",
            )
            collected.signals.extend(urlscan_search_signals(scans[domain]))
        if scans[domain].get("found") is not True:
            collected.consents.append(
                ConsentProposal(
                    tool="urlscan_submit",
                    args={"url": normalized.url, "visibility": "unlisted"},
                    target_display=normalized.url,
                )
            )

    checked: set[str] = set()
    for index, normalized in targets:
        domain = normalized.registrable_domain or normalized.host
        if domain in checked:
            continue
        checked.add(domain)
        for tool, label, to_signals in (
            ("vt_domain_report", "VirusTotal", vt_domain_signals),
            ("domain_rdap", "RDAP", rdap_signals),
        ):
            if not has_budget():
                break
            data = await record(
                tool, {"domain": domain}, _source(label, index), f"link_{index}_{tool}"
            )
            collected.signals.extend(to_signals(data))

    await drop_unconfigured_consents(collected, caller.hub)
    finish_status(collected)
    return collected


# Which configuration probe decides whether a submit proposal can work at all.
_SUBMIT_CONFIG = {"vt_submit_url": "vt_configured", "urlscan_submit": "urlscan_configured"}


async def drop_unconfigured_consents(collected: Collected, hub: McpHub) -> None:
    """Do not ask for consent to a scan that cannot run because the service has no key."""
    probes = {_SUBMIT_CONFIG[p.tool] for p in collected.consents if p.tool in _SUBMIT_CONFIG}
    missing: set[str] = set()
    for probe in sorted(probes):
        try:
            result = await hub.call(probe, {})
        except Exception:  # noqa: BLE001 - unknown state keeps the proposal
            continue
        if result.ok and isinstance(result.data, dict) and result.data.get("configured") is False:
            missing.add(probe)
    if missing:
        collected.consents = [
            proposal
            for proposal in collected.consents
            if _SUBMIT_CONFIG.get(proposal.tool) not in missing
        ]


def _consent_domain(proposal: ConsentProposal) -> str:
    host = (urlsplit(str(proposal.args.get("url") or "")).hostname or "").lower()
    return registrable_domain(host) or host


def finish_status(collected: Collected) -> None:
    missing = {
        str(signal.value.get("domain") or "").lower()
        for signal in collected.signals
        if signal.signal_id == "domain_not_found"
    }
    if missing:
        collected.signals = [
            signal for signal in collected.signals if signal.signal_id != "https_certificate"
        ]
        # A domain that does not resolve has nothing to scan: do not ask for consent to send it.
        collected.consents = [
            proposal
            for proposal in collected.consents
            if _consent_domain(proposal) not in missing
            and not ("" in missing and collected.kind is not CheckKind.MESSAGE)
        ]
    if collected.consents and settings.data_snapshot_path:
        collected.consents = []
        collected.warnings.append(
            "У режимі знімка нові сканування не пропонуються: дані нікуди не надсилаються."
        )
    collected.sources_answered = _unique(collected.sources_answered)
    collected.sources_failed = _unique(collected.sources_failed)
    collected.warnings = _unique(collected.warnings)
    if collected.consents:
        collected.status = RunStatus.AWAITING_CONSENT
    elif collected.sources_failed or (
        not collected.sources_answered
        and collected.kind
        in {
            CheckKind.URL,
            CheckKind.DOMAIN,
            CheckKind.EMAIL,
            CheckKind.USERNAME,
        }
    ):
        collected.status = RunStatus.PARTIAL
    else:
        collected.status = RunStatus.COMPLETED


async def persist_consents(
    session: AsyncSession,
    run_id: uuid.UUID,
    consents: list[ConsentProposal],
) -> list[PendingAction]:
    actions: list[PendingAction] = []
    for proposal in consents:
        action = await propose_action(
            session,
            run_id,
            proposal.tool,
            proposal.args,
            target_display=proposal.target_display,
        )
        actions.append(action)
    return actions


def merge_model_extras(collected: Collected, caller: ToolCaller) -> None:
    known = {signal.signal_id for signal in collected.signals}
    for invocation in caller.invocations:
        if invocation.tool != "urlscan_result" or not invocation.result.ok:
            continue
        data = invocation.result.data or {}
        if data.get("ready") is not True:
            continue
        collected.evidence["urlscan_result"] = data
        for signal in urlscan_result_signals(data):
            if signal.signal_id not in known:
                collected.signals.append(signal)
                known.add(signal.signal_id)
        if "URLScan" not in collected.sources_answered:
            collected.sources_answered.append("URLScan")
