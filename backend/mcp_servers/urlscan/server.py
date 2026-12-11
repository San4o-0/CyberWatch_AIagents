from __future__ import annotations

import os
import uuid as uuid_lib
from typing import Any, Literal
from urllib.parse import urlsplit

from mcp.server import MCPServer

from mcp_servers.common.env import load_api_key
from mcp_servers.common.errors import ToolError, ToolErrorCode, error_payload
from mcp_servers.common.http import fetch_json
from mcp_servers.common.rate_limit import AsyncRateLimiter
from mcp_servers.common.validation import normalize_domain, normalize_url

mcp = MCPServer("urlscan-mcp")
RATE_LIMITER = AsyncRateLimiter(float(os.environ.get("URLSCAN_MIN_INTERVAL_S", "1")))
BASE_URL = os.environ.get("URLSCAN_BASE_URL", "https://urlscan.io/api/v1").rstrip("/")


def _headers(*, required: bool = True) -> dict[str, str]:
    key = load_api_key("URLSCAN_API_KEY")
    if key:
        return {"API-Key": key}
    if required:
        raise ToolError(
            ToolErrorCode.NOT_CONFIGURED,
            "URLScan недоступний: не налаштовано ключ API",
        )
    return {}


def _error(exc: ToolError) -> dict[str, object]:
    if exc.status_code in {401, 403} and not load_api_key("URLSCAN_API_KEY"):
        # Since 2026 urlscan.io answers many unauthenticated calls with 401/403: a setup gap.
        return error_payload(
            ToolErrorCode.NOT_CONFIGURED, "URLScan потребує ключ API для цього запиту"
        )
    return error_payload(exc.code, str(exc), retry_after=exc.retry_after)


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


_SECURITY_HEADERS = frozenset(
    {
        "strict-transport-security",
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
        "access-control-allow-origin",
        "access-control-allow-credentials",
        "server",
        "x-powered-by",
        "set-cookie",
    }
)


def _header_string(value: Any) -> str:
    if isinstance(value, list):
        return "; ".join(str(item) for item in value)
    return str(value)


def _security_summary(requests: list[Any]) -> dict[str, Any]:
    for request in requests:
        if not isinstance(request, dict):
            continue
        request_block = _as_dict(request.get("request"))
        request_data = _as_dict(request_block.get("request"))
        response_block = _as_dict(request.get("response"))
        response_data = _as_dict(response_block.get("response"))
        raw_headers = _as_dict(response_data.get("headers"))
        if not raw_headers:
            continue
        headers = {str(key).lower(): _header_string(value) for key, value in raw_headers.items()}
        selected = {key: value for key, value in headers.items() if key in _SECURITY_HEADERS}
        cookies_raw = headers.get("set-cookie")
        cookies = [cookies_raw] if cookies_raw else []
        return {
            "url": request_data.get("url"),
            "status_code": response_data.get("status"),
            "server": headers.get("server"),
            "content_type": headers.get("content-type"),
            "headers": selected,
            "cookies": cookies,
        }
    return {}


def _search_item(item: dict[str, Any]) -> dict[str, Any]:
    task = _as_dict(item.get("task"))
    page = _as_dict(item.get("page"))
    verdicts = _as_dict(item.get("verdicts"))
    overall = _as_dict(verdicts.get("overall"))
    scan_id = item.get("_id")
    return {
        "uuid": scan_id,
        "url": page.get("url") or task.get("url"),
        "domain": page.get("domain") or _host(str(page.get("url") or "")),
        "time": task.get("time"),
        "malicious": bool(overall.get("malicious", False)),
        "score": overall.get("score"),
        "categories": overall.get("categories") or [],
        "screenshot": task.get("screenshotURL"),
        "result_url": item.get("result")
        or (f"https://urlscan.io/result/{scan_id}/" if scan_id else None),
    }


@mcp.tool()
async def urlscan_configured() -> dict[str, Any]:
    """Чи налаштовано ключ URLScan (потрібен для нового сканування)."""
    return {"configured": bool(load_api_key("URLSCAN_API_KEY"))}


@mcp.tool()
async def urlscan_search(query: str) -> dict[str, Any]:
    """Наявні сканування за доменом або URL: дата, вердикт, скриншот."""
    try:
        raw = query.strip()
        if raw.startswith(("http://", "https://")):
            normalized = normalize_url(raw)
            search_query = f'page.url:"{normalized}"'
        else:
            search_query = f"domain:{normalize_domain(raw)}"
        headers = _headers(required=False)
        await RATE_LIMITER.wait()
        payload = await fetch_json(
            "GET",
            f"{BASE_URL}/search/",
            headers=headers,
            params={"q": search_query, "size": 10},
        )
    except ToolError as exc:
        return _error(exc)
    except Exception:
        return error_payload(ToolErrorCode.UNAVAILABLE, "URLScan тимчасово недоступний")

    if not isinstance(payload, dict):
        return error_payload(ToolErrorCode.UNAVAILABLE, "URLScan повернув неочікувану відповідь")
    raw_results = payload.get("results")
    results = _as_list(raw_results)
    items = [_search_item(item) for item in results if isinstance(item, dict)]
    return {
        "found": bool(items),
        "query": search_query,
        "results": items[:10],
        "total": payload.get("total"),
    }


@mcp.tool()
async def urlscan_submit(
    url: str, visibility: Literal["unlisted", "public", "private"] = "unlisted"
) -> dict[str, Any]:
    """Нове сканування. Побічний ефект, лише після згоди користувача."""
    try:
        normalized = normalize_url(url)
        headers = _headers()
        await RATE_LIMITER.wait()
        payload = await fetch_json(
            "POST",
            f"{BASE_URL}/scan/",
            headers=headers,
            json_body={"url": normalized, "visibility": visibility},
        )
    except ToolError as exc:
        return _error(exc)
    except Exception:
        return error_payload(ToolErrorCode.UNAVAILABLE, "URLScan тимчасово недоступний")

    if not isinstance(payload, dict):
        return error_payload(ToolErrorCode.UNAVAILABLE, "URLScan повернув неочікувану відповідь")
    scan_uuid = payload.get("uuid")
    return {
        "submitted": True,
        "url": normalized,
        "uuid": scan_uuid,
        "visibility": visibility,
        "result_url": payload.get("result")
        or (f"https://urlscan.io/result/{scan_uuid}/" if scan_uuid else None),
        "message": payload.get("message") or "Сканування прийнято URLScan",
    }


@mcp.tool()
async def urlscan_result(uuid: str) -> dict[str, Any]:
    """Результат сканування: вердикт, перенаправлення, домени й IP запитів, скриншот."""
    try:
        scan_uuid = str(uuid_lib.UUID(uuid.strip()))
    except ValueError:
        return error_payload(ToolErrorCode.INVALID_INPUT, "Некоректний ідентифікатор сканування")

    try:
        headers = _headers(required=False)
        await RATE_LIMITER.wait()
        payload = await fetch_json(
            "GET",
            f"{BASE_URL}/result/{scan_uuid}/",
            headers=headers,
        )
    except ToolError as exc:
        if exc.code is ToolErrorCode.NOT_FOUND:
            return {"ready": False, "uuid": scan_uuid}
        return _error(exc)
    except Exception:
        return error_payload(ToolErrorCode.UNAVAILABLE, "URLScan тимчасово недоступний")

    if not isinstance(payload, dict):
        return error_payload(ToolErrorCode.UNAVAILABLE, "URLScan повернув неочікувану відповідь")

    task = _as_dict(payload.get("task"))
    page = _as_dict(payload.get("page"))
    verdicts = _as_dict(payload.get("verdicts"))
    overall = _as_dict(verdicts.get("overall"))
    lists = _as_dict(payload.get("lists"))
    data = _as_dict(payload.get("data"))
    requests = _as_list(data.get("requests"))

    redirects: list[str] = []
    for request in requests:
        if not isinstance(request, dict):
            continue
        response = _as_dict(request.get("response"))
        target = response.get("redirectURL")
        if isinstance(target, str) and target and target not in redirects:
            redirects.append(target)
        if len(redirects) >= 10:
            break

    submitted_url = task.get("url") or ""
    final_url = page.get("url") or ""
    initial_host = _host(str(submitted_url))
    final_host = _host(str(final_url))
    redirect_hosts = {_host(value) for value in redirects if _host(value)}
    page_info = {
        key: page.get(key)
        for key in ("asn", "asnname", "country", "ip", "server", "status")
        if page.get(key) is not None
    }

    return {
        "ready": True,
        "uuid": scan_uuid,
        "submitted_url": submitted_url,
        "final_url": final_url,
        "final_domain": page.get("domain") or final_host,
        "page_info": page_info,
        "redirects": redirects,
        "redirected_to_other_domain": bool(redirect_hosts - {initial_host})
        or (bool(initial_host and final_host and initial_host != final_host)),
        "malicious": bool(overall.get("malicious", False)),
        "score": overall.get("score"),
        "categories": overall.get("categories") or [],
        "tags": overall.get("tags") or [],
        "domains": _as_list(lists.get("domains"))[:30],
        "ips": _as_list(lists.get("ips"))[:30],
        "urls": _as_list(lists.get("urls"))[:30],
        "security": _security_summary(requests),
        "screenshot": task.get("screenshotURL"),
        "result_url": f"https://urlscan.io/result/{scan_uuid}/",
    }


if __name__ == "__main__":
    mcp.run()
