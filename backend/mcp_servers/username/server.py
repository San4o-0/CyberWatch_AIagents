from __future__ import annotations

import asyncio
import logging
from functools import lru_cache
from importlib.resources import files
from typing import Any, cast
from urllib.parse import urlsplit

from mcp.server import MCPServer

from mcp_servers.common.env import load_setting
from mcp_servers.common.errors import ToolError, ToolErrorCode, error_payload
from mcp_servers.common.rate_limit import AsyncRateLimiter
from mcp_servers.common.validation import normalize_username
from mcp_servers.username.filtering import filter_username_payload

mcp = MCPServer("username-mcp")
RATE_LIMITER = AsyncRateLimiter(float(load_setting("MAIGRET_MIN_INTERVAL_S", "2")))
SEARCH_LOCK = asyncio.Lock()
MAIGRET_LOGGER = logging.getLogger("maigret")

SOURCE = "Maigret"

# These networks are checked even when they fall outside the top-N popularity
# slice. They are the ones users ask about most often.
PRIORITY_SITES = (
    "Instagram",
    "TikTok",
    "Threads",
    "Facebook",
    "Twitter",
    "Telegram",
    "YouTube",
    "LinkedIn",
    "GitHub",
    "Reddit",
    "Pinterest",
    "Snapchat",
    "Tumblr",
    "Bluesky",
    "Discord",
)


def _int_setting(name: str, default: int) -> int:
    try:
        return max(1, int(load_setting(name, str(default))))
    except ValueError:
        return default


def _excluded_tags() -> list[str]:
    raw = load_setting("MAIGRET_EXCLUDED_TAGS", "nsfw,adult,porn,dating")
    return [item.strip().lower() for item in raw.split(",") if item.strip()]


def _top_sites() -> int:
    return _int_setting("MAIGRET_TOP_SITES", 300)


def _max_accounts() -> int:
    return _int_setting("MAIGRET_MAX_ACCOUNTS", 500)


def _timeout_s() -> int:
    return _int_setting("MAIGRET_TIMEOUT_S", 6)


def _hard_timeout_s() -> int:
    return _int_setting("MAIGRET_HARD_TIMEOUT_S", 45)


def _max_connections() -> int:
    return _int_setting("MAIGRET_MAX_CONNECTIONS", 60)


@lru_cache(maxsize=1)
def _database() -> Any:
    """Load the bundled Maigret site database once per server process."""
    logging.getLogger("maigret").setLevel(logging.ERROR)
    logging.getLogger("maigret.sites").setLevel(logging.ERROR)
    from maigret.sites import MaigretDatabase  # noqa: PLC0415

    path = files("maigret") / "resources" / "data.json"
    return MaigretDatabase().load_from_path(str(path))


def _site_meta(sites: dict[str, Any]) -> dict[str, dict[str, Any]]:
    meta: dict[str, dict[str, Any]] = {}
    for name, site in sites.items():
        tags = getattr(site, "tags", None) or []
        rank = getattr(site, "alexa_rank", None)
        if not isinstance(rank, int):
            rank = getattr(site, "rank", None)
        meta[str(name)] = {
            "tags": [str(tag) for tag in tags if str(tag).strip()],
            "rank": rank if isinstance(rank, int) else None,
        }
    return meta


def _status_name(status: Any) -> str:
    raw = getattr(status, "status", status)
    return str(raw)


def _is_found(status: Any) -> bool:
    checker = getattr(status, "is_found", None)
    if not callable(checker):
        return False
    return bool(checker())


def _looks_like_profile(url: str, username: str) -> bool:
    parts = urlsplit(url)
    if (not parts.path or parts.path == "/") and not parts.query:
        return username.casefold() in url.casefold()
    return True


def _sites_for_search(db: Any, *, top: int, excluded_tags: list[str]) -> dict[str, Any]:
    sites = cast(
        dict[str, Any],
        db.ranked_sites_dict(
            top=top,
            excluded_tags=excluded_tags,
            disabled=False,
        ),
    )
    known = db.sites_dict
    excluded = {tag.lower() for tag in excluded_tags}
    for name in PRIORITY_SITES:
        site = known.get(name)
        if site is None or name in sites or getattr(site, "disabled", False):
            continue
        tags = {str(tag).lower() for tag in (getattr(site, "tags", None) or [])}
        if tags & excluded:
            continue
        sites[name] = site
    return sites


def _summarize_results(
    results: dict[str, Any],
    site_meta: dict[str, dict[str, Any]],
    *,
    username: str,
    limit: int,
    excluded_tags: list[str],
) -> dict[str, Any]:
    accounts: list[dict[str, Any]] = []
    unresolved: list[dict[str, Any]] = []
    answered = 0
    unknown = 0
    seen_urls: set[str] = set()

    for name, item in results.items():
        if not isinstance(item, dict):
            continue
        status = item.get("status")
        if status is None:
            continue
        if _is_found(status):
            url = str(item.get("url_user") or "").strip()
            if (
                not url.startswith(("http://", "https://"))
                or url in seen_urls
                or not _looks_like_profile(url, username)
            ):
                continue
            seen_urls.add(url)
            meta = site_meta.get(str(name), {})
            tags = meta.get("tags") or []
            rank = meta.get("rank")
            if rank is None and isinstance(item.get("rank"), int):
                rank = item["rank"]
            accounts.append(
                {
                    "site": str(name),
                    "url": url,
                    "tags": [str(tag) for tag in tags][:10],
                    "rank": rank,
                }
            )
            answered += 1
        elif _status_name(status) == "Available":
            answered += 1
        else:
            unknown += 1
            if str(name) in PRIORITY_SITES:
                meta = site_meta.get(str(name), {})
                unresolved.append(
                    {
                        "site": str(name),
                        "status": _status_name(status),
                        "rank": meta.get("rank"),
                    }
                )

    accounts.sort(
        key=lambda item: (
            item.get("rank") is None,
            item.get("rank") or 0,
            str(item.get("site") or "").casefold(),
        )
    )
    unresolved.sort(
        key=lambda item: (
            item.get("rank") is None,
            item.get("rank") or 0,
            str(item.get("site") or "").casefold(),
        )
    )
    max_accounts = _max_accounts()
    return {
        "found": bool(accounts),
        "count": len(accounts),
        "accounts": accounts[:max_accounts],
        "unresolved": unresolved,
        "checked": len(results),
        "answered": answered,
        "unknown": unknown,
        "inconclusive": not accounts and answered == 0 and unknown > 0,
        "source": SOURCE,
        "limit": limit,
        "excluded_tags": excluded_tags,
        "truncated": len(accounts) > max_accounts,
    }


async def _search(username: str) -> dict[str, Any]:
    from maigret import search as maigret_search  # noqa: PLC0415

    db = _database()
    excluded = _excluded_tags()
    sites = _sites_for_search(db, top=_top_sites(), excluded_tags=excluded)
    if not sites:
        raise ToolError(ToolErrorCode.UNAVAILABLE, "База сайтів Maigret порожня")

    meta = _site_meta(sites)
    async with asyncio.timeout(_hard_timeout_s()):
        results = await maigret_search(
            username=username,
            site_dict=sites,
            logger=MAIGRET_LOGGER,
            timeout=_timeout_s(),
            max_connections=min(len(sites), _max_connections()),
            no_progressbar=True,
            is_parsing_enabled=False,
        )
    return filter_username_payload(
        _summarize_results(
            results,
            meta,
            username=username,
            limit=len(sites),
            excluded_tags=excluded,
        )
    )


@mcp.tool()
async def username_search(username: str) -> dict[str, Any]:
    """Публічні акаунти за нікнеймом. Не є доказом належності акаунта особі."""
    try:
        normalized = normalize_username(username)
    except ToolError as exc:
        return error_payload(exc.code, str(exc))

    await RATE_LIMITER.wait()
    try:
        async with SEARCH_LOCK:
            return await _search(normalized)
    except ToolError as exc:
        return error_payload(exc.code, str(exc))
    except TimeoutError:
        return error_payload(
            ToolErrorCode.TIMEOUT,
            "Maigret не встиг завершити перевірку за відведений час",
        )
    except Exception as exc:  # noqa: BLE001
        return error_payload(
            ToolErrorCode.UNAVAILABLE,
            f"Maigret тимчасово недоступний: {type(exc).__name__}",
        )


if __name__ == "__main__":
    mcp.run()
