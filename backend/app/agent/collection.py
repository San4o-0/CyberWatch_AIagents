from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from typing import Any

from email_validator import EmailNotValidError, validate_email
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.consent import propose_action
from app.agent.registry import TOOLS
from app.agent.signals import (
    hibp_signals,
    lookalike_signals,
    message_signals,
    rdap_signals,
    urlscan_result_signals,
    urlscan_search_signals,
    vt_domain_signals,
    vt_url_signals,
)
from app.analysis.domains import registrable_domain
from app.analysis.extract_links import MAX_LINKS_PER_MESSAGE, extract_links
from app.analysis.masking import hash_target, mask_email
from app.analysis.message_cues import MessageCue, detect_cues
from app.analysis.normalize_url import InvalidUrlError, normalize_url
from app.analysis.risk_score import RiskSignal
from app.analysis.ssrf_guard import host_is_public, is_forbidden_target
from app.config import settings
from app.db.models import PendingAction
from app.enums import CheckKind, RunStatus
from app.mcp_client.client import McpHub, ToolResult
from app.services.cache import cache_key, get_cached, put_cached

SOURCE_LABELS = {
    "vt_url_report": "VirusTotal",
    "vt_domain_report": "VirusTotal",
    "urlscan_search": "URLScan",
    "urlscan_result": "URLScan",
    "hibp_breaches": "HIBP",
    "domain_rdap": "RDAP",
    "domain_dns": "DNS",
}
ERROR_TEXT = {
    "rate_limited": "перевищено ліміт запитів",
    "unavailable": "сервіс недоступний",
    "timeout": "тайм-аут",
    "not_found": "даних не знайдено",
    "invalid_input": "некоректні дані",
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


class ToolCaller:
    def __init__(self, hub: McpHub, session: AsyncSession) -> None:
        self.hub = hub
        self.session = session
        self.external_calls = 0
        self.invocations: list[ToolInvocation] = []
        self._seen: dict[tuple[str, str], ToolResult] = {}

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

        service = TOOLS[tool].server
        key = cache_key(service, cache_target or canonical)
        cached = await get_cached(self.session, key)
        if cached is not None:
            result = ToolResult(ok=True, data={**cached, "cached": True})
            self._seen[seen_key] = result
            self.invocations.append(ToolInvocation(tool=tool, args=args, result=result))
            return result

        result = await self.hub.call(tool, args)
        self.external_calls += 1
        if result.ok and result.data is not None:
            await put_cached(self.session, key, result.data)
        self._seen[seen_key] = result
        self.invocations.append(ToolInvocation(tool=tool, args=args, result=result))
        return result


def _record_source(
    result: ToolResult,
    *,
    label: str,
    answered: list[str],
    failed: list[str],
    warnings: list[str],
    definitive_negative: bool = False,
) -> dict[str, Any]:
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
    url_data = _record_source(
        url_report,
        label="VirusTotal",
        answered=collected.sources_answered,
        failed=collected.sources_failed,
        warnings=collected.warnings,
    )
    collected.signals.extend(vt_url_signals(url_data))
    collected.evidence["vt_url_report"] = url_data

    scan_search = await caller.call("urlscan_search", {"query": domain})
    scan_data = _record_source(
        scan_search,
        label="URLScan",
        answered=collected.sources_answered,
        failed=collected.sources_failed,
        warnings=collected.warnings,
    )
    collected.signals.extend(urlscan_search_signals(scan_data))
    collected.evidence["urlscan_search"] = scan_data

    domain_report = await caller.call("vt_domain_report", {"domain": domain})
    domain_data = _record_source(
        domain_report,
        label="VirusTotal",
        answered=collected.sources_answered,
        failed=collected.sources_failed,
        warnings=collected.warnings,
    )
    collected.signals.extend(vt_domain_signals(domain_data))
    collected.evidence["vt_domain_report"] = domain_data

    rdap = await caller.call("domain_rdap", {"domain": domain})
    rdap_data = _record_source(
        rdap,
        label="RDAP",
        answered=collected.sources_answered,
        failed=collected.sources_failed,
        warnings=collected.warnings,
    )
    collected.signals.extend(rdap_signals(rdap_data))
    collected.evidence["domain_rdap"] = rdap_data

    dns = await caller.call("domain_dns", {"domain": domain})
    dns_data = _record_source(
        dns,
        label="DNS",
        answered=collected.sources_answered,
        failed=collected.sources_failed,
        warnings=collected.warnings,
    )
    collected.evidence["domain_dns"] = dns_data

    collected.signals.extend(lookalike_signals(normalized.host))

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

    _finish_status(collected)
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
    domain_data = _record_source(
        domain_report,
        label="VirusTotal",
        answered=collected.sources_answered,
        failed=collected.sources_failed,
        warnings=collected.warnings,
    )
    collected.signals.extend(vt_domain_signals(domain_data))
    collected.evidence["vt_domain_report"] = domain_data

    rdap = await caller.call("domain_rdap", {"domain": registrable})
    rdap_data = _record_source(
        rdap,
        label="RDAP",
        answered=collected.sources_answered,
        failed=collected.sources_failed,
        warnings=collected.warnings,
    )
    collected.signals.extend(rdap_signals(rdap_data))
    collected.evidence["domain_rdap"] = rdap_data

    dns = await caller.call("domain_dns", {"domain": registrable})
    dns_data = _record_source(
        dns,
        label="DNS",
        answered=collected.sources_answered,
        failed=collected.sources_failed,
        warnings=collected.warnings,
    )
    collected.evidence["domain_dns"] = dns_data

    collected.signals.extend(lookalike_signals(host))
    _finish_status(collected)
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
    data = _record_source(
        result,
        label="HIBP",
        answered=collected.sources_answered,
        failed=collected.sources_failed,
        warnings=collected.warnings,
        definitive_negative=True,
    )
    collected.signals.extend(hibp_signals(data))
    collected.evidence["hibp_breaches"] = data
    _finish_status(collected)
    return collected


async def collect_message(message: str, caller: ToolCaller) -> Collected:
    links = extract_links(message)
    cues = detect_cues(message)
    collected = Collected(
        kind=CheckKind.MESSAGE,
        target_display=message.strip().replace("\n", " ")[:200],
        target_hash=hash_target(message),
        message_text=message,
    )
    collected.sources_answered.append("message_cues")
    collected.signals.extend(message_signals(cues))

    for index, link in enumerate(links[:MAX_LINKS_PER_MESSAGE], start=1):
        if caller.external_calls >= settings.agent_max_tool_calls:
            collected.warnings.append("Ліміт перевірок посилань вичерпано")
            break
        try:
            normalized = await _ensure_public_url(link)
        except (InvalidTargetError, RefusedError) as exc:
            collected.warnings.append(f"Посилання {index} пропущено: {exc}")
            continue

        host = normalized.registrable_domain or normalized.host
        label = _source("VirusTotal", index)
        result = await caller.call("vt_url_report", {"url": normalized.url})
        data = _record_source(
            result,
            label=label,
            answered=collected.sources_answered,
            failed=collected.sources_failed,
            warnings=collected.warnings,
        )
        collected.signals.extend(vt_url_signals(data))
        collected.evidence[f"link_{index}_vt_url_report"] = data
        collected.signals.extend(lookalike_signals(normalized.host))

        if caller.external_calls < settings.agent_max_tool_calls:
            scan_label = _source("URLScan", index)
            scan_result = await caller.call("urlscan_search", {"query": host})
            scan_data = _record_source(
                scan_result,
                label=scan_label,
                answered=collected.sources_answered,
                failed=collected.sources_failed,
                warnings=collected.warnings,
            )
            collected.signals.extend(urlscan_search_signals(scan_data))
            collected.evidence[f"link_{index}_urlscan_search"] = scan_data

            if scan_data.get("found") is not True:
                collected.consents.append(
                    ConsentProposal(
                        tool="urlscan_submit",
                        args={"url": normalized.url, "visibility": "unlisted"},
                        target_display=normalized.url,
                    )
                )

    _finish_status(collected)
    return collected


def _finish_status(collected: Collected) -> None:
    collected.sources_answered = _unique(collected.sources_answered)
    collected.sources_failed = _unique(collected.sources_failed)
    collected.warnings = _unique(collected.warnings)
    if collected.consents:
        collected.status = RunStatus.AWAITING_CONSENT
    elif collected.sources_failed or (
        not collected.sources_answered
        and collected.kind in {CheckKind.URL, CheckKind.DOMAIN, CheckKind.EMAIL}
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


def _upsert_evidence(
    collected: Collected,
    key: str,
    data: dict[str, Any],
) -> None:
    if data:
        collected.evidence[key] = data


def _label_for_link(index: int) -> str:
    return f"посилання {index}"


def collected_from_invocations(
    *,
    kind: CheckKind,
    target: str,
    invocations: list[ToolInvocation],
    message_text: str | None = None,
    cues: list[MessageCue] | None = None,
) -> Collected | None:
    """Build the same signal set from model-selected tool calls."""
    if kind is CheckKind.URL:
        try:
            normalized = normalize_url(target)
        except InvalidUrlError:
            return None
        host = normalized.registrable_domain or normalized.host
        collected = Collected(
            kind=kind,
            target_display=normalized.url,
            target_hash=hash_target(normalized.url),
        )
        for invocation in invocations:
            data = _record_source(
                invocation.result,
                label=SOURCE_LABELS.get(invocation.tool, invocation.tool),
                answered=collected.sources_answered,
                failed=collected.sources_failed,
                warnings=collected.warnings,
            )
            _upsert_evidence(collected, invocation.tool, data)
            if invocation.tool == "vt_url_report":
                collected.signals.extend(vt_url_signals(data))
            elif invocation.tool == "urlscan_search":
                collected.signals.extend(urlscan_search_signals(data))
            elif invocation.tool == "urlscan_result":
                collected.signals.extend(urlscan_result_signals(data))
            elif invocation.tool == "vt_domain_report":
                collected.signals.extend(vt_domain_signals(data))
            elif invocation.tool == "domain_rdap":
                collected.signals.extend(rdap_signals(data))
        collected.signals.extend(lookalike_signals(normalized.host))
        if collected.evidence.get("vt_url_report", {}).get("found") is not True:
            collected.consents.append(
                ConsentProposal(
                    tool="vt_submit_url",
                    args={"url": normalized.url},
                    target_display=normalized.url,
                )
            )
        scan_found = (
            collected.evidence.get("urlscan_search", {}).get("found") is True
            or collected.evidence.get("urlscan_result", {}).get("ready") is True
        )
        if not scan_found:
            collected.consents.append(
                ConsentProposal(
                    tool="urlscan_submit",
                    args={"url": normalized.url, "visibility": "unlisted"},
                    target_display=normalized.url,
                )
            )
        if not collected.sources_answered and not collected.evidence:
            return None
        _finish_status(collected)
        return collected

    if kind is CheckKind.DOMAIN:
        try:
            normalized = normalize_url(f"https://{target}")
        except InvalidUrlError:
            return None
        host = normalized.host
        collected = Collected(
            kind=kind,
            target_display=host,
            target_hash=hash_target(host),
        )
        for invocation in invocations:
            data = _record_source(
                invocation.result,
                label=SOURCE_LABELS.get(invocation.tool, invocation.tool),
                answered=collected.sources_answered,
                failed=collected.sources_failed,
                warnings=collected.warnings,
            )
            _upsert_evidence(collected, invocation.tool, data)
            if invocation.tool == "vt_domain_report":
                collected.signals.extend(vt_domain_signals(data))
            elif invocation.tool == "domain_rdap":
                collected.signals.extend(rdap_signals(data))
        collected.signals.extend(lookalike_signals(host))
        if not collected.sources_answered and not collected.evidence:
            return None
        _finish_status(collected)
        return collected

    if kind is CheckKind.MESSAGE:
        collected = Collected(
            kind=kind,
            target_display=(message_text or target).strip().replace("\n", " ")[:200],
            target_hash=hash_target(message_text or target),
            message_text=message_text,
        )
        collected.sources_answered.append("message_cues")
        collected.signals.extend(message_signals(cues or []))
        link_indexes: dict[str, int] = {}
        for link in extract_links(message_text or target):
            try:
                normalized = normalize_url(link)
            except InvalidUrlError:
                continue
            link_indexes[normalized.url] = len(link_indexes) + 1
        for invocation in invocations:
            url_arg = str(invocation.args.get("url") or "")
            try:
                normalized_arg = normalize_url(url_arg) if url_arg else None
            except InvalidUrlError:
                normalized_arg = None
            index = link_indexes.get(normalized_arg.url if normalized_arg else "", 1)
            label = _source(
                SOURCE_LABELS.get(invocation.tool, invocation.tool),
                index,
            )
            data = _record_source(
                invocation.result,
                label=label,
                answered=collected.sources_answered,
                failed=collected.sources_failed,
                warnings=collected.warnings,
            )
            _upsert_evidence(collected, f"link_{index}_{invocation.tool}", data)
            if invocation.tool == "vt_url_report":
                collected.signals.extend(vt_url_signals(data))
            elif invocation.tool == "urlscan_search":
                collected.signals.extend(urlscan_search_signals(data))
            elif invocation.tool == "urlscan_result":
                collected.signals.extend(urlscan_result_signals(data))
            if normalized_arg is not None:
                collected.signals.extend(lookalike_signals(normalized_arg.host))
            if (
                invocation.tool == "urlscan_search"
                and data.get("found") is not True
                and normalized_arg
            ):
                collected.consents.append(
                    ConsentProposal(
                        tool="urlscan_submit",
                        args={"url": normalized_arg.url, "visibility": "unlisted"},
                        target_display=normalized_arg.url,
                    )
                )
        if not invocations and link_indexes:
            return None
        _finish_status(collected)
        return collected

    return None
