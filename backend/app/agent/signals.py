from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

from app.analysis.domains import domain_label, registrable_domain
from app.analysis.email_domains import is_disposable, is_mail_provider, provider_lookalike
from app.analysis.lookalike import lookalike_check
from app.analysis.message_cues import MessageCue
from app.analysis.risk_score import Impact, RiskSignal
from app.mcp_client.snapshot import snapshot_now


def parse_datetime(value: Any) -> datetime | None:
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


def age_days(value: Any) -> int | None:
    parsed = parse_datetime(value)
    if parsed is None:
        return None
    now = snapshot_now() or datetime.now(UTC)
    return max(0, (now - parsed).days)


def _signal(
    signal_id: str,
    source: str,
    impact: Impact,
    value: dict[str, Any],
) -> RiskSignal:
    return RiskSignal(signal_id=signal_id, source=source, impact=impact, value=value)


def vt_url_signals(data: dict[str, Any]) -> list[RiskSignal]:
    if not data.get("found"):
        return []
    malicious = int(data.get("malicious") or 0)
    suspicious = int(data.get("suspicious") or 0)
    if malicious >= 3:
        impact = Impact.HIGH
    elif malicious >= 1 or suspicious >= 2:
        impact = Impact.MEDIUM
    else:
        return []
    return [
        _signal(
            "vt_url_reputation",
            "VirusTotal",
            impact,
            {
                "malicious": malicious,
                "suspicious": suspicious,
                "harmless": int(data.get("harmless") or 0),
                "last_analysis_date": data.get("last_analysis_date"),
            },
        )
    ]


def urlscan_search_signals(data: dict[str, Any]) -> list[RiskSignal]:
    results = data.get("results")
    if not isinstance(results, list):
        return []
    malicious = [
        result for result in results if isinstance(result, dict) and result.get("malicious") is True
    ]
    if not malicious:
        return []
    return [
        _signal(
            "urlscan_verdict",
            "URLScan",
            Impact.HIGH,
            {
                "matches": len(malicious),
                "uuids": [item.get("uuid") for item in malicious[:5]],
                "score": malicious[0].get("score"),
            },
        )
    ]


def urlscan_result_signals(data: dict[str, Any]) -> list[RiskSignal]:
    if not data.get("ready"):
        return []
    signals: list[RiskSignal] = []
    if data.get("malicious") is True:
        signals.append(
            _signal(
                "urlscan_verdict",
                "URLScan",
                Impact.HIGH,
                {"score": data.get("score"), "final_url": data.get("final_url")},
            )
        )
    if data.get("redirected_to_other_domain") is True:
        signals.append(
            _signal(
                "urlscan_redirect",
                "URLScan",
                Impact.MEDIUM,
                {
                    "submitted_url": data.get("submitted_url"),
                    "final_url": data.get("final_url"),
                    "redirects": data.get("redirects") or [],
                },
            )
        )
    final_url = str(data.get("final_url") or "")
    if final_url.startswith("http://"):
        signals.append(
            _signal(
                "https_certificate",
                "URLScan",
                Impact.LOW,
                {"reason": "no_https", "url": final_url},
            )
        )
    return signals


def vt_domain_signals(data: dict[str, Any]) -> list[RiskSignal]:
    if not data.get("found"):
        return []
    signals: list[RiskSignal] = []
    days = age_days(data.get("creation_date"))
    if days is not None and days < 30:
        signals.append(
            _signal(
                "domain_new",
                "VirusTotal",
                Impact.MEDIUM,
                {"age_days": days, "creation_date": data.get("creation_date")},
            )
        )
    certificate = data.get("last_https_certificate")
    if not isinstance(certificate, dict):
        signals.append(
            _signal(
                "https_certificate",
                "VirusTotal",
                Impact.LOW,
                {"reason": "no_certificate"},
            )
        )
    else:
        cert_days = age_days(certificate.get("not_before"))
        if cert_days is not None and cert_days < 7:
            signals.append(
                _signal(
                    "https_certificate",
                    "VirusTotal",
                    Impact.LOW,
                    {"reason": "new_certificate", "age_days": cert_days},
                )
            )
    return signals


def rdap_signals(data: dict[str, Any]) -> list[RiskSignal]:
    if not data.get("found"):
        return []
    days = age_days(data.get("registered_at"))
    if days is None or days >= 30:
        return []
    return [
        _signal(
            "domain_new",
            "RDAP",
            Impact.MEDIUM,
            {"age_days": days, "registered_at": data.get("registered_at")},
        )
    ]


def lookalike_signals(domain: str) -> list[RiskSignal]:
    match = lookalike_check(domain)
    if match is None:
        return []
    return [
        _signal(
            "lookalike_brand",
            "lookalike_check",
            Impact.HIGH,
            {
                "brand": match.brand,
                "brand_domain": match.brand_domain,
                "distance": match.distance,
                "homoglyphs": match.homoglyphs,
                "punycode": match.punycode,
                "reason": match.reason,
            },
        )
    ]


RISKY_TLDS = frozenset(
    {
        "zip",
        "mov",
        "top",
        "xyz",
        "click",
        "country",
        "gq",
        "tk",
        "ml",
        "cf",
        "ga",
        "work",
        "rest",
        "cam",
        "icu",
        "sbs",
        "cfd",
        "lol",
        "bond",
        "quest",
        "buzz",
        "monster",
    }
)
PHISHING_DOMAIN_WORDS = frozenset(
    {
        "login",
        "signin",
        "logon",
        "verify",
        "verification",
        "secure",
        "account",
        "update",
        "unlock",
        "confirm",
        "recovery",
        "wallet",
        "refund",
        "prize",
        "bonus",
    }
)


def dns_exists(data: dict[str, Any]) -> bool | None:
    errors = data.get("errors")
    if isinstance(errors, list) and "nxdomain" in errors:
        return False
    return True if data.get("found") is True else None


def dns_signals(data: dict[str, Any]) -> list[RiskSignal]:
    if dns_exists(data) is not False:
        return []
    return [_signal("domain_not_found", "DNS", Impact.LOW, {"domain": data.get("domain")})]


def domain_shape_signals(host: str) -> list[RiskSignal]:
    registrable = registrable_domain(host) or host
    signals: list[RiskSignal] = []
    tld = registrable.rsplit(".", 1)[-1].lower()
    if tld in RISKY_TLDS:
        signals.append(_signal("risky_tld", "domain_analysis", Impact.LOW, {"tld": tld}))
    if lookalike_check(host) is None:
        tokens = re.split(r"[^a-z]+", domain_label(registrable).lower())
        words = sorted({token for token in tokens if token in PHISHING_DOMAIN_WORDS})
        if words:
            signals.append(
                _signal("phishing_keywords", "domain_analysis", Impact.LOW, {"words": words})
            )
    return signals


def email_domain_signals(domain: str, dns_data: dict[str, Any] | None) -> list[RiskSignal]:
    signals: list[RiskSignal] = []
    if is_disposable(domain):
        signals.append(_signal("email_disposable", "email_domain", Impact.LOW, {"domain": domain}))
    provider = provider_lookalike(domain)
    # gmail.com is Google's own domain, not a look-alike of it: a known provider is never
    # compared with the brand list (brands.json also lists these as owned domains).
    brand = lookalike_check(domain) if provider is None and not is_mail_provider(domain) else None
    if provider is not None or brand is not None:
        signals.append(
            _signal(
                "email_domain_lookalike",
                "email_domain",
                Impact.HIGH,
                {"domain": domain, "imitates": provider or (brand.brand_domain if brand else "")},
            )
        )
    if dns_data is not None:
        exists = dns_exists(dns_data)
        errors = [str(error) for error in dns_data.get("errors") or []]
        mx_records = (dns_data.get("records") or {}).get("MX") or []
        if exists is False:
            signals.append(
                _signal("email_domain_missing", "DNS", Impact.MEDIUM, {"domain": domain})
            )
        elif exists and not mx_records and not any(e.startswith("MX:") for e in errors):
            signals.append(_signal("email_no_mx", "DNS", Impact.LOW, {"domain": domain}))
    return signals


def message_signals(cues: list[MessageCue]) -> list[RiskSignal]:
    if not cues:
        return []
    impact = Impact.MEDIUM if len(cues) >= 2 else Impact.LOW
    return [
        _signal(
            "message_manipulation",
            "message_cues",
            impact,
            {
                "count": len(cues),
                "cues": [{"cue_id": cue.cue_id, "quote": cue.quote} for cue in cues],
                "quotes": [cue.quote for cue in cues],
            },
        )
    ]


def hibp_signals(data: dict[str, Any]) -> list[RiskSignal]:
    if not data.get("found"):
        return []
    breaches = data.get("breaches")
    if not isinstance(breaches, list) or not breaches:
        return []

    details: list[dict[str, Any]] = []
    for item in breaches[:20]:
        if not isinstance(item, dict):
            continue
        details.append(
            {
                "name": item.get("name"),
                "title": item.get("title"),
                "domain": item.get("domain"),
                "breach_date": item.get("breach_date"),
                "added_date": item.get("added_date"),
                "data_classes": item.get("data_classes") or [],
                "is_verified": item.get("is_verified"),
                "is_sensitive": item.get("is_sensitive"),
                "is_spam_list": item.get("is_spam_list"),
                "pwn_count": item.get("pwn_count"),
                "description": item.get("description"),
                "disclosure_url": item.get("disclosure_url"),
                "attribution": item.get("attribution"),
                "is_malware": item.get("is_malware"),
                "is_fabricated": item.get("is_fabricated"),
                "is_retired": item.get("is_retired"),
                "is_subscription_free": item.get("is_subscription_free"),
                "industry": item.get("industry"),
            }
        )
    if not details:
        return []

    classes = " ".join(
        str(value).lower() for item in details for value in (item.get("data_classes") or [])
    )
    has_credentials = any(
        marker in classes
        for marker in (
            "password",
            "password hints",
            "security questions",
            "auth tokens",
            "credentials",
        )
    )
    has_financial = any(
        marker in classes for marker in ("credit card", "bank account", "payment", "financial")
    )
    has_identity = any(
        marker in classes
        for marker in (
            "email addresses",
            "phone numbers",
            "physical addresses",
            "dates of birth",
            "passport",
            "national id",
        )
    )
    verified = any(item.get("is_verified") is True for item in details)
    sensitive = any(item.get("is_sensitive") is True for item in details)
    spam_only = all(item.get("is_spam_list") is True for item in details)
    dates = [str(item.get("breach_date")) for item in details if item.get("breach_date")]
    most_recent = max(dates) if dates else None

    if spam_only:
        severity = Impact.LOW
        reason = "лише спам-список"
    elif has_credentials and verified:
        severity = Impact.HIGH
        reason = "у витоку були паролі/секрети, витік верифікований"
    elif has_credentials:
        severity = Impact.MEDIUM
        reason = "у витоку були паролі/секрети"
    elif has_financial or sensitive:
        severity = Impact.MEDIUM
        reason = "у витоку були фінансові або чутливі дані"
    else:
        severity = Impact.LOW
        reason = "у витоку були лише базові дані"

    names = [str(item.get("name")) for item in details if item.get("name")]
    source = str(data.get("source") or "HIBP")
    reported_count = data.get("count")
    count = (
        reported_count if isinstance(reported_count, int) and reported_count > 0 else len(details)
    )
    return [
        _signal(
            "email_breaches",
            source,
            severity,
            {
                "count": count,
                "breaches": names[:10],
                "breach_details": details[:10],
                "has_credentials": has_credentials,
                "has_financial": has_financial,
                "has_identity": has_identity,
                "verified": verified,
                "sensitive": sensitive,
                "spam_only": spam_only,
                "most_recent": most_recent,
                "severity_reason": reason,
            },
        )
    ]


def username_signals(data: dict[str, Any]) -> list[RiskSignal]:
    accounts = data.get("accounts")
    unresolved = data.get("unresolved")
    has_unresolved = isinstance(unresolved, list) and bool(unresolved)
    if (not isinstance(accounts, list) or not accounts) and not has_unresolved:
        return []

    cleaned: list[dict[str, Any]] = []
    tags: set[str] = set()
    seen_urls: set[str] = set()
    for item in (accounts if isinstance(accounts, list) else [])[:200]:
        if not isinstance(item, dict):
            continue
        site = str(item.get("site") or "").strip()
        url = str(item.get("url") or "").strip()
        if not site or not url.startswith(("http://", "https://")) or url in seen_urls:
            continue
        seen_urls.add(url)
        item_tags = [
            str(tag).strip()
            for tag in (item.get("tags") or [])
            if isinstance(tag, str) and tag.strip()
        ][:10]
        tags.update(tag.lower() for tag in item_tags)
        rank = item.get("rank")
        cleaned.append(
            {
                "site": site,
                "url": url,
                "tags": item_tags,
                "rank": rank if isinstance(rank, int) else None,
            }
        )
    if not cleaned and not has_unresolved:
        return []

    reported = data.get("count")
    count = reported if isinstance(reported, int) and reported > 0 else len(cleaned)
    sensitive = bool(tags & {"nsfw", "adult", "porn", "dating"})
    return [
        _signal(
            "username_accounts",
            "Maigret",
            Impact.MEDIUM if sensitive else Impact.LOW,
            {
                "count": count,
                "accounts": cleaned[:200],
                "unresolved": data.get("unresolved") or [],
                "checked": data.get("checked"),
                "answered": data.get("answered"),
                "sites": [item["site"] for item in cleaned[:10]],
                "categories": sorted(tags)[:20],
                "sensitive_categories": sensitive,
            },
        )
    ]


def numbers_in(value: Any) -> set[int]:
    found: set[int] = set()
    if isinstance(value, bool):
        return found
    if isinstance(value, int):
        found.add(value)
    elif isinstance(value, float):
        found.add(int(value))
    elif isinstance(value, str):
        for match in re.finditer(r"\d+", value):
            found.add(int(match.group(0)))
    elif isinstance(value, list):
        for item in value:
            found |= numbers_in(item)
    elif isinstance(value, dict):
        for item in value.values():
            found |= numbers_in(item)
    return found
