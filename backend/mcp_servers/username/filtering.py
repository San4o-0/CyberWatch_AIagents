from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

# Russian country-code TLDs, including punycode for .рф.
_RU_TLDS = (".ru", ".su", ".xn--p1ai")

# Russian platforms that use non-.ru domains.
_RU_DOMAINS = (
    "vk.com",
    "vk.company",
    "vkontakte.ru",
    "ok.ru",
    "mail.ru",
    "yandex.ru",
    "yandex.com",
    "yandex.net",
    "ya.ru",
    "dzen.ru",
    "rutube.ru",
    "livejournal.com",
    "habr.com",
    "avito.ru",
    "avito.com",
    "ozon.ru",
    "ozon.com",
    "wildberries.ru",
    "wildberries.com",
    "sber.ru",
    "sberbank.ru",
    "sberbank.com",
    "sber.com",
    "tinkoff.ru",
    "tbank.ru",
    "alfabank.ru",
    "gosuslugi.ru",
    "ria.ru",
    "lenta.ru",
    "rbc.ru",
    "kommersant.ru",
    "kinopoisk.ru",
    "auto.ru",
    "2gis.ru",
    "2gis.com",
    "rambler.ru",
    "userapi.com",
    "yoomoney.ru",
    "vtb.ru",
)

# Fallback for unresolved entries that have no URL yet.
_RU_SITES = {
    "vk",
    "vkontakte",
    "вконтакте",
    "ok",
    "одноклассники",
    "mail.ru",
    "mailru",
    "yandex",
    "яндекс",
    "dzen",
    "дзен",
    "rutube",
    "livejournal",
    "habr",
    "avito",
    "ozon",
    "wildberries",
    "sber",
    "sberbank",
    "tinkoff",
    "tbank",
    "alfa",
    "alfabank",
    "gosuslugi",
    "госуслуги",
    "ria",
    "lenta",
    "rbc",
    "kommersant",
    "kinopoisk",
    "2gis",
    "rambler",
    "sferum",
    "yoomoney",
    "vtb",
}


def is_russian_host(host: str) -> bool:
    normalized = host.strip().lower().rstrip(".")
    if not normalized:
        return False
    if normalized.endswith(_RU_TLDS):
        return True
    return any(normalized == domain or normalized.endswith("." + domain) for domain in _RU_DOMAINS)


def is_russian_site(site: str, url: str = "") -> bool:
    if url:
        try:
            host = urlsplit(url).hostname or ""
        except ValueError:
            host = ""
        if host and is_russian_host(host):
            return True
    return site.strip().casefold() in _RU_SITES


def filter_username_payload(data: dict[str, Any]) -> dict[str, Any]:
    """Drop Russian sites and keep only confirmed/found accounts.

    Unresolved networks (login required, captcha, timeout, not found) are also
    removed: the report must not list sites where the account was not confirmed.
    """
    if not isinstance(data, dict):
        return data

    excluded = 0
    accounts = data.get("accounts")
    if isinstance(accounts, list):
        kept_accounts: list[dict[str, Any]] = []
        for item in accounts:
            if not isinstance(item, dict):
                continue
            if is_russian_site(str(item.get("site") or ""), str(item.get("url") or "")):
                excluded += 1
                continue
            kept_accounts.append(item)
        data["accounts"] = kept_accounts
        data["count"] = len(kept_accounts)
        data["found"] = bool(kept_accounts)

    if isinstance(data.get("unresolved"), list):
        data["unresolved"] = []

    if excluded:
        data["excluded_russian"] = excluded
    return data
