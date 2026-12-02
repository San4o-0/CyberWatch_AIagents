from __future__ import annotations

import os
from typing import Any
from urllib.parse import quote

from mcp.server import MCPServer

from mcp_servers.common.env import load_api_key
from mcp_servers.common.errors import ToolError, ToolErrorCode, error_payload
from mcp_servers.common.http import fetch_json
from mcp_servers.common.rate_limit import AsyncRateLimiter
from mcp_servers.common.validation import normalize_email

mcp = MCPServer("hibp-mcp")
RATE_LIMITER = AsyncRateLimiter(float(os.environ.get("HIBP_MIN_INTERVAL_S", "6")))
BASE_URL = os.environ.get("HIBP_BASE_URL", "https://haveibeenpwned.com/api/v3").rstrip("/")


def _headers() -> dict[str, str]:
    key = load_api_key("HIBP_API_KEY")
    if not key:
        raise ToolError(
            ToolErrorCode.UNAVAILABLE,
            "Have I Been Pwned недоступний: не налаштовано ключ API",
        )
    return {"hibp-api-key": key}


def _breach_summary(breach: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": breach.get("Name"),
        "title": breach.get("Title"),
        "domain": breach.get("Domain"),
        "breach_date": breach.get("BreachDate"),
        "added_date": breach.get("AddedDate"),
        "pwn_count": breach.get("PwnCount"),
        "data_classes": breach.get("DataClasses") or [],
        "is_verified": breach.get("IsVerified"),
        "is_sensitive": breach.get("IsSensitive"),
        "is_spam_list": breach.get("IsSpamList"),
    }


@mcp.tool()
async def hibp_breaches(email: str) -> dict[str, Any]:
    """Витоки для адреси: назва сервісу, дата, типи даних. Адреса не логується."""
    try:
        normalized = normalize_email(email)
        headers = _headers()
        await RATE_LIMITER.wait()
        payload = await fetch_json(
            "GET",
            f"{BASE_URL}/breachedaccount/{quote(normalized, safe='@')}",
            headers=headers,
            params={"truncateResponse": "false"},
        )
    except ToolError as exc:
        if exc.code is ToolErrorCode.NOT_FOUND:
            return {"found": False, "count": 0, "breaches": []}
        return error_payload(exc.code, str(exc), retry_after=exc.retry_after)
    except Exception:
        return error_payload(
            ToolErrorCode.UNAVAILABLE,
            "Have I Been Pwned тимчасово недоступний",
        )

    if not isinstance(payload, list):
        return error_payload(
            ToolErrorCode.UNAVAILABLE,
            "Have I Been Pwned повернув неочікувану відповідь",
        )
    breaches = [_breach_summary(item) for item in payload if isinstance(item, dict)]
    breaches.sort(key=lambda item: str(item.get("breach_date") or ""), reverse=True)
    return {"found": bool(breaches), "count": len(breaches), "breaches": breaches}


if __name__ == "__main__":
    mcp.run()
