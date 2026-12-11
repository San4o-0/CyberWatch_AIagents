from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from mcp.server import MCPServer

from mcp_servers.common.env import load_api_key
from mcp_servers.common.errors import ToolError, ToolErrorCode, error_payload
from mcp_servers.common.http import fetch_json
from mcp_servers.common.quarantine import neutral_name, read_quarantined
from mcp_servers.common.rate_limit import WindowRateLimiter
from mcp_servers.common.validation import normalize_domain, normalize_url

mcp = MCPServer("virustotal-mcp")
# Free public API: 4 requests per minute. A 61 s window keeps a margin for clock skew.
RATE_LIMITER = WindowRateLimiter(
    int(os.environ.get("VIRUSTOTAL_REQUESTS_PER_MINUTE", "4")),
    float(os.environ.get("VIRUSTOTAL_RATE_WINDOW_S", "61")),
)
BASE_URL = os.environ.get("VIRUSTOTAL_BASE_URL", "https://www.virustotal.com/api/v3").rstrip("/")


def _headers() -> dict[str, str]:
    key = load_api_key("VIRUSTOTAL_API_KEY")
    if not key:
        raise ToolError(
            ToolErrorCode.NOT_CONFIGURED,
            "VirusTotal недоступний: не налаштовано ключ API",
        )
    return {"x-apikey": key}


def _iso(timestamp: int | float | None) -> str | None:
    if timestamp is None:
        return None
    try:
        return datetime.fromtimestamp(float(timestamp), UTC).isoformat()
    except OverflowError, OSError, ValueError:
        return None


def _url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


def _error(exc: ToolError) -> dict[str, object]:
    return error_payload(exc.code, str(exc), retry_after=exc.retry_after)


@mcp.tool()
async def vt_url_report(url: str) -> dict[str, Any]:
    """Наявний звіт VirusTotal для URL: спрацювання, категорії, дата аналізу."""
    normalized = ""
    try:
        normalized = normalize_url(url)
        headers = _headers()
        await RATE_LIMITER.wait()
        payload = await fetch_json(
            "GET",
            f"{BASE_URL}/urls/{_url_id(normalized)}",
            headers=headers,
        )
    except ToolError as exc:
        if exc.code is ToolErrorCode.NOT_FOUND and normalized:
            return {"found": False, "url": normalized}
        return _error(exc)
    except Exception:
        return error_payload(ToolErrorCode.UNAVAILABLE, "VirusTotal тимчасово недоступний")

    if not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
        return error_payload(ToolErrorCode.UNAVAILABLE, "VirusTotal повернув неочікувану відповідь")
    attributes = payload["data"].get("attributes")
    if not isinstance(attributes, dict):
        attributes = {}
    stats = attributes.get("last_analysis_stats")
    if not isinstance(stats, dict):
        stats = {}
    return {
        "found": True,
        "url": normalized,
        "malicious": int(stats.get("malicious", 0)),
        "suspicious": int(stats.get("suspicious", 0)),
        "harmless": int(stats.get("harmless", 0)),
        "undetected": int(stats.get("undetected", 0)),
        "categories": attributes.get("categories") or {},
        "last_analysis_date": _iso(attributes.get("last_analysis_date")),
        "last_submission_date": _iso(attributes.get("last_submission_date")),
        "first_submission_date": _iso(attributes.get("first_submission_date")),
        "reputation": attributes.get("reputation"),
        "times_submitted": attributes.get("times_submitted"),
        "last_final_url": attributes.get("last_final_url"),
        "permalink": f"https://www.virustotal.com/gui/url/{_url_id(normalized)}",
    }


_SHA256 = re.compile(r"^[0-9a-f]{64}$")


@mcp.tool()
async def vt_file_report(sha256: str) -> dict[str, Any]:
    """Наявний звіт VirusTotal для файлу за SHA-256: спрацювання, тип, підпис, загроза."""
    digest = sha256.strip().lower()
    if not _SHA256.match(digest):
        return error_payload(ToolErrorCode.INVALID_INPUT, "Некоректний SHA-256")
    try:
        headers = _headers()
        await RATE_LIMITER.wait()
        payload = await fetch_json("GET", f"{BASE_URL}/files/{digest}", headers=headers)
    except ToolError as exc:
        if exc.code is ToolErrorCode.NOT_FOUND:
            return {"found": False, "sha256": digest}
        return _error(exc)
    except Exception:
        return error_payload(ToolErrorCode.UNAVAILABLE, "VirusTotal тимчасово недоступний")

    if not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
        return error_payload(ToolErrorCode.UNAVAILABLE, "VirusTotal повернув неочікувану відповідь")
    attributes = payload["data"].get("attributes")
    if not isinstance(attributes, dict):
        attributes = {}
    stats = attributes.get("last_analysis_stats")
    if not isinstance(stats, dict):
        stats = {}
    signature = attributes.get("signature_info")
    if not isinstance(signature, dict):
        signature = {}
    threat = attributes.get("popular_threat_classification")
    if not isinstance(threat, dict):
        threat = {}
    return {
        "found": True,
        "sha256": digest,
        "malicious": int(stats.get("malicious", 0)),
        "suspicious": int(stats.get("suspicious", 0)),
        "harmless": int(stats.get("harmless", 0)),
        "undetected": int(stats.get("undetected", 0)),
        "type_description": attributes.get("type_description"),
        "meaningful_name": attributes.get("meaningful_name"),
        "size": attributes.get("size"),
        "threat_label": threat.get("suggested_threat_label"),
        "signed": signature.get("verified"),
        "signers": signature.get("signers"),
        "first_submission_date": _iso(attributes.get("first_submission_date")),
        "last_analysis_date": _iso(attributes.get("last_analysis_date")),
        "permalink": f"https://www.virustotal.com/gui/file/{digest}",
    }


_ANALYSIS_ID = re.compile(r"^[A-Za-z0-9=_\-:]{8,200}$")
DIRECT_UPLOAD_BYTES = 32 * 1024 * 1024
_UPLOAD_DOMAIN = "virustotal.com"


def _is_upload_url(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    parts = urlsplit(value)
    host = (parts.hostname or "").lower()
    return (
        parts.scheme == "https"
        and not parts.username
        and (host == _UPLOAD_DOMAIN or host.endswith(f".{_UPLOAD_DOMAIN}"))
    )


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


@mcp.tool()
async def vt_configured() -> dict[str, Any]:
    """Чи налаштовано ключ VirusTotal."""
    return {"configured": bool(load_api_key("VIRUSTOTAL_API_KEY"))}


@mcp.tool()
async def vt_upload_file(path: str, file_name: str) -> dict[str, Any]:
    """Надсилає файл з карантину у VirusTotal. Побічний ефект: файл стає доступним VirusTotal."""
    try:
        content = await asyncio.to_thread(read_quarantined, path)
        headers = _headers()
        upload_url = f"{BASE_URL}/files"
        if len(content) > DIRECT_UPLOAD_BYTES:
            await RATE_LIMITER.wait()
            issued = await fetch_json("GET", f"{BASE_URL}/files/upload_url", headers=headers)
            candidate = issued.get("data") if isinstance(issued, dict) else None
            if not _is_upload_url(candidate):
                return error_payload(
                    ToolErrorCode.UNAVAILABLE, "VirusTotal не видав адресу для великого файлу"
                )
            upload_url = str(candidate)
        await RATE_LIMITER.wait()
        payload = await fetch_json(
            "POST",
            upload_url,
            headers=headers,
            files={"file": (neutral_name(file_name), content)},
            timeout_s=900,
        )
    except ToolError as exc:
        return _error(exc)
    except Exception:
        return error_payload(ToolErrorCode.UNAVAILABLE, "VirusTotal тимчасово недоступний")

    data = payload.get("data") if isinstance(payload, dict) else None
    analysis_id = data.get("id") if isinstance(data, dict) else None
    if not isinstance(analysis_id, str) or not analysis_id:
        return error_payload(ToolErrorCode.UNAVAILABLE, "VirusTotal не прийняв файл")
    return {
        "submitted": True,
        "analysis_id": analysis_id,
        "sha256": hashlib.sha256(content).hexdigest(),
    }


@mcp.tool()
async def vt_analysis(analysis_id: str) -> dict[str, Any]:
    """Стан аналізу надісланого файлу у VirusTotal: черга, триває або результат."""
    if not _ANALYSIS_ID.match(analysis_id):
        return error_payload(ToolErrorCode.INVALID_INPUT, "Некоректний ідентифікатор аналізу")
    try:
        headers = _headers()
        await RATE_LIMITER.wait()
        payload = await fetch_json("GET", f"{BASE_URL}/analyses/{analysis_id}", headers=headers)
    except ToolError as exc:
        return _error(exc)
    except Exception:
        return error_payload(ToolErrorCode.UNAVAILABLE, "VirusTotal тимчасово недоступний")

    body = _as_dict(payload)
    attributes = _as_dict(_as_dict(body.get("data")).get("attributes"))
    if not attributes:
        return error_payload(ToolErrorCode.UNAVAILABLE, "VirusTotal повернув неочікувану відповідь")
    stats = _as_dict(attributes.get("stats"))
    file_info = _as_dict(_as_dict(body.get("meta")).get("file_info"))
    status = str(attributes.get("status") or "queued")
    return {
        "status": status,
        "completed": status == "completed",
        "malicious": int(stats.get("malicious", 0)),
        "suspicious": int(stats.get("suspicious", 0)),
        "harmless": int(stats.get("harmless", 0)),
        "undetected": int(stats.get("undetected", 0)),
        "sha256": file_info.get("sha256"),
    }


@mcp.tool()
async def vt_domain_report(domain: str) -> dict[str, Any]:
    """Репутація домену, дата створення, останній HTTPS-сертифікат, статистика."""
    normalized = ""
    try:
        normalized = normalize_domain(domain)
        headers = _headers()
        await RATE_LIMITER.wait()
        payload = await fetch_json(
            "GET",
            f"{BASE_URL}/domains/{normalized}",
            headers=headers,
        )
    except ToolError as exc:
        if exc.code is ToolErrorCode.NOT_FOUND and normalized:
            return {"found": False, "domain": normalized}
        return _error(exc)
    except Exception:
        return error_payload(ToolErrorCode.UNAVAILABLE, "VirusTotal тимчасово недоступний")

    if not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
        return error_payload(ToolErrorCode.UNAVAILABLE, "VirusTotal повернув неочікувану відповідь")
    attributes = payload["data"].get("attributes")
    if not isinstance(attributes, dict):
        attributes = {}

    certificate = attributes.get("last_https_certificate")
    cert_summary: dict[str, Any] | None = None
    if isinstance(certificate, dict):
        validity = certificate.get("validity")
        if not isinstance(validity, dict):
            validity = {}
        issuer = certificate.get("issuer")
        subject = certificate.get("subject")
        cert_summary = {
            "not_before": validity.get("not_before"),
            "not_after": validity.get("not_after"),
            "issuer": issuer if isinstance(issuer, dict) else {},
            "subject": subject if isinstance(subject, dict) else {},
        }

    stats = attributes.get("last_analysis_stats")
    if not isinstance(stats, dict):
        stats = {}
    return {
        "found": True,
        "domain": normalized,
        "reputation": attributes.get("reputation"),
        "creation_date": _iso(attributes.get("creation_date")),
        "registrar": attributes.get("registrar"),
        "categories": attributes.get("categories") or {},
        "malicious": int(stats.get("malicious", 0)),
        "suspicious": int(stats.get("suspicious", 0)),
        "harmless": int(stats.get("harmless", 0)),
        "last_https_certificate": cert_summary,
        "permalink": f"https://www.virustotal.com/gui/domain/{normalized}",
    }


@mcp.tool()
async def vt_submit_url(url: str) -> dict[str, Any]:
    """Нове сканування URL. Побічний ефект, лише після згоди користувача."""
    try:
        normalized = normalize_url(url)
        headers = _headers()
        await RATE_LIMITER.wait()
        payload = await fetch_json(
            "POST",
            f"{BASE_URL}/urls",
            headers=headers,
            data={"url": normalized},
        )
    except ToolError as exc:
        return _error(exc)
    except Exception:
        return error_payload(ToolErrorCode.UNAVAILABLE, "VirusTotal тимчасово недоступний")

    if not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
        return error_payload(ToolErrorCode.UNAVAILABLE, "VirusTotal повернув неочікувану відповідь")
    return {
        "submitted": True,
        "url": normalized,
        "analysis_id": payload["data"].get("id"),
        "analysis_type": payload["data"].get("type"),
        "message": "Сканування прийнято VirusTotal",
    }


if __name__ == "__main__":
    mcp.run()
