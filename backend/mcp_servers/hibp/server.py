from __future__ import annotations

from typing import Any
from urllib.parse import quote

from mcp.server import MCPServer

from mcp_servers.common.env import load_api_key, load_setting
from mcp_servers.common.errors import ToolError, ToolErrorCode, error_payload
from mcp_servers.common.http import fetch_json
from mcp_servers.common.rate_limit import AsyncRateLimiter
from mcp_servers.common.validation import normalize_email

mcp = MCPServer("hibp-mcp")
RATE_LIMITER = AsyncRateLimiter(float(load_setting("HIBP_MIN_INTERVAL_S", "6")))
XON_RATE_LIMITER = AsyncRateLimiter(float(load_setting("XON_MIN_INTERVAL_S", "1.5")))
BASE_URL = load_setting("HIBP_BASE_URL", "https://haveibeenpwned.com/api/v3").rstrip("/")
XON_BASE_URL = load_setting("XON_BASE_URL", "https://api.xposedornot.com").rstrip("/")

HIBP_SOURCE = "HIBP"
XON_SOURCE = "XposedOrNot"
MAX_BREACHES = 50
XON_FALLBACK_CODES = {
    ToolErrorCode.RATE_LIMITED,
    ToolErrorCode.TIMEOUT,
    ToolErrorCode.UNAVAILABLE,
}


def _xon_enabled() -> bool:
    return load_setting("XON_FALLBACK", "false").strip().lower() in {"1", "true", "yes", "on"}


def _provider() -> str:
    """auto — HIBP з fallback; xon — безкоштовний XposedOrNot; hibp — лише HIBP."""
    value = load_setting("BREACH_PROVIDER", "auto").strip().lower()
    if value in {"xon", "xposedornot", "xposed-or-not", "xposed_or_not"}:
        return "xon"
    if value == "hibp":
        return "hibp"
    return "auto"


def _headers() -> dict[str, str]:
    key = load_api_key("HIBP_API_KEY")
    if not key:
        raise ToolError(
            ToolErrorCode.NOT_CONFIGURED,
            "Have I Been Pwned недоступний: не налаштовано ключ API",
        )
    return {"hibp-api-key": key}


def _empty(source: str) -> dict[str, Any]:
    return {"found": False, "count": 0, "breaches": [], "source": source}


def _error(source: str, exc: ToolError) -> dict[str, Any]:
    payload = error_payload(exc.code, str(exc), retry_after=exc.retry_after)
    payload["source"] = source
    return payload


def _clip(value: Any, limit: int = 1200) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text[:limit] if text else None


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
        "description": _clip(breach.get("Description")),
        "disclosure_url": breach.get("DisclosureUrl"),
        "attribution": _clip(breach.get("Attribution"), 500),
        "is_malware": breach.get("IsMalware"),
        "is_fabricated": breach.get("IsFabricated"),
        "is_retired": breach.get("IsRetired"),
        "is_subscription_free": breach.get("IsSubscriptionFree"),
        "industry": breach.get("Industry"),
    }


def _xon_data_classes(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    if isinstance(value, str):
        parts = value.replace(",", ";").split(";")
        return [part.strip() for part in parts if part.strip()]
    return []


def _xon_reference(breach: dict[str, Any]) -> str | None:
    references = breach.get("references")
    if isinstance(references, list):
        for item in references:
            text = str(item).strip()
            if text.startswith(("http://", "https://")):
                return text
    if isinstance(references, str) and references.startswith(("http://", "https://")):
        return references
    return None


def _xon_bool(value: Any) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes"}


def _xon_breach_summary(breach: dict[str, Any]) -> dict[str, Any]:
    name = breach.get("breach") or breach.get("breachID")
    verified = str(breach.get("verified") or "").strip().lower()
    return {
        "name": name,
        "title": name,
        "domain": breach.get("domain"),
        "breach_date": breach.get("xposed_date") or breach.get("breachedDate"),
        "added_date": breach.get("added") or breach.get("addedDate"),
        "pwn_count": breach.get("xposed_records") or breach.get("exposedRecords"),
        "data_classes": _xon_data_classes(breach.get("xposed_data")),
        "is_verified": verified in {"yes", "true", "1"},
        "is_sensitive": bool(breach.get("sensitive") or False),
        "is_spam_list": bool(breach.get("is_spam_list") or False),
        "description": _clip(
            breach.get("details") or breach.get("description") or breach.get("summary")
        ),
        "disclosure_url": _xon_reference(breach),
        "attribution": _clip(breach.get("attribution"), 500),
        "is_malware": _xon_bool(breach.get("malware") or breach.get("is_malware")),
        "is_fabricated": _xon_bool(breach.get("fabricated") or breach.get("is_fabricated")),
        "is_retired": _xon_bool(breach.get("retired") or breach.get("is_retired")),
        "is_subscription_free": None,
        "industry": breach.get("industry") or breach.get("sector"),
    }


def _sorted_breaches(breaches: list[dict[str, Any]]) -> list[dict[str, Any]]:
    breaches.sort(key=lambda item: str(item.get("breach_date") or ""), reverse=True)
    return breaches


def _breach_payload(breaches: list[dict[str, Any]], source: str) -> dict[str, Any]:
    total = len(breaches)
    payload: dict[str, Any] = {
        "found": total > 0,
        "count": total,
        "breaches": breaches[:MAX_BREACHES],
        "source": source,
    }
    if total > MAX_BREACHES:
        payload["truncated"] = True
    return payload


async def _hibp_breaches(normalized: str) -> dict[str, Any]:
    headers = _headers()
    await RATE_LIMITER.wait()
    payload = await fetch_json(
        "GET",
        f"{BASE_URL}/breachedaccount/{quote(normalized, safe='@')}",
        headers=headers,
        params={"truncateResponse": "false"},
    )
    if not isinstance(payload, list):
        raise ToolError(
            ToolErrorCode.UNAVAILABLE,
            "Have I Been Pwned повернув неочікувану відповідь",
        )
    breaches = [_breach_summary(item) for item in payload if isinstance(item, dict)]
    breaches = _sorted_breaches(breaches)
    return _breach_payload(breaches, HIBP_SOURCE)


async def _xon_breaches(normalized: str) -> dict[str, Any]:
    await XON_RATE_LIMITER.wait()
    payload = await fetch_json(
        "GET",
        f"{XON_BASE_URL}/v1/breach-analytics",
        params={"email": normalized},
    )
    if not isinstance(payload, dict):
        raise ToolError(
            ToolErrorCode.UNAVAILABLE,
            "XposedOrNot повернув неочікувану відповідь",
        )

    details: list[Any] = []
    exposed = payload.get("ExposedBreaches")
    if isinstance(exposed, dict):
        candidate = exposed.get("breaches_details")
        if isinstance(candidate, list):
            details = candidate

    breaches: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for item in details:
        if not isinstance(item, dict):
            continue
        summary = _xon_breach_summary(item)
        if not summary["name"]:
            continue
        key = (str(summary["name"]), str(summary["breach_date"] or ""))
        if key in seen:
            continue
        seen.add(key)
        breaches.append(summary)

    breaches = _sorted_breaches(breaches)
    return _breach_payload(breaches, XON_SOURCE)


async def _xon_or_error(normalized: str) -> dict[str, Any]:
    try:
        return await _xon_breaches(normalized)
    except ToolError as exc:
        return _error(XON_SOURCE, exc)
    except Exception:
        return _error(
            XON_SOURCE,
            ToolError(ToolErrorCode.UNAVAILABLE, "XposedOrNot тимчасово недоступний"),
        )


@mcp.tool()
async def hibp_breaches(email: str) -> dict[str, Any]:
    """Витоки для адреси: назва сервісу, дата, типи даних. Адреса не логується."""
    try:
        normalized = normalize_email(email)
    except ToolError as exc:
        return error_payload(exc.code, str(exc))

    provider = _provider()
    if provider == "xon":
        return await _xon_or_error(normalized)

    if not load_api_key("HIBP_API_KEY"):
        if provider == "hibp":
            return _error(
                HIBP_SOURCE,
                ToolError(
                    ToolErrorCode.NOT_CONFIGURED,
                    "Have I Been Pwned недоступний: не налаштовано ключ API",
                ),
            )
        if not _xon_enabled():
            return _error(
                HIBP_SOURCE,
                ToolError(
                    ToolErrorCode.UNAVAILABLE,
                    "HIBP недоступний: немає ключа. Безкоштовна альтернатива: "
                    "XON_FALLBACK=true або BREACH_PROVIDER=xon",
                ),
            )
        return await _xon_or_error(normalized)

    try:
        return await _hibp_breaches(normalized)
    except ToolError as exc:
        if exc.code is ToolErrorCode.NOT_FOUND:
            return _empty(HIBP_SOURCE)
        if provider == "auto" and _xon_enabled() and exc.code in XON_FALLBACK_CODES:
            return await _xon_or_error(normalized)
        return _error(HIBP_SOURCE, exc)
    except Exception:
        if provider == "auto" and _xon_enabled():
            return await _xon_or_error(normalized)
        return _error(
            HIBP_SOURCE,
            ToolError(ToolErrorCode.UNAVAILABLE, "Have I Been Pwned тимчасово недоступний"),
        )


if __name__ == "__main__":
    mcp.run()
