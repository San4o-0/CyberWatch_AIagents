from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from app.schemas.audit import AuditCheck

TRACKER_CATALOG: dict[str, str] = {
    "google-analytics.com": "analytics",
    "googletagmanager.com": "analytics",
    "hotjar.com": "analytics",
    "segment.com": "analytics",
    "mixpanel.com": "analytics",
    "clarity.ms": "analytics",
    "matomo.cloud": "analytics",
    "plausible.io": "analytics",
    "doubleclick.net": "ads",
    "googlesyndication.com": "ads",
    "adnxs.com": "ads",
    "criteo.com": "ads",
    "taboola.com": "ads",
    "outbrain.com": "ads",
    "facebook.net": "social",
    "facebook.com": "social",
    "instagram.com": "social",
    "tiktok.com": "social",
    "linkedin.com": "social",
    "twitter.com": "social",
    "x.com": "social",
    "youtube.com": "media",
    "intercom.io": "support",
    "zendesk.com": "support",
    "drift.com": "support",
    "crisp.chat": "support",
    "tawk.to": "support",
    "stripe.com": "payments",
    "paypal.com": "payments",
    "checkout.com": "payments",
    "liqpay.ua": "payments",
    "wayforpay.com": "payments",
    "cloudflare.com": "cdn",
    "cloudflareinsights.com": "analytics",
    "akamaihd.net": "cdn",
    "fastly.net": "cdn",
    "cloudfront.net": "cdn",
    "jsdelivr.net": "cdn",
    "unpkg.com": "cdn",
    "sentry.io": "monitoring",
    "bugsnag.com": "monitoring",
    "newrelic.com": "monitoring",
    "datadoghq.com": "monitoring",
}

CATEGORY_LABELS = {
    "analytics": "аналітика",
    "ads": "реклама",
    "social": "соцмережі",
    "media": "медіа",
    "support": "чат/підтримка",
    "payments": "платежі",
    "cdn": "CDN",
    "monitoring": "моніторинг",
    "other": "інші",
}


@dataclass(frozen=True)
class PrivacySummary:
    third_party: list[str] = field(default_factory=list)
    trackers: dict[str, list[str]] = field(default_factory=dict)
    other: list[str] = field(default_factory=list)


def _category(domain: str) -> str | None:
    for suffix, category in TRACKER_CATALOG.items():
        if domain == suffix or domain.endswith(f".{suffix}"):
            return category
    return None


def classify_third_party(host: str, domains: list[Any]) -> PrivacySummary:
    clean_host = host.lower().rstrip(".")
    third_party: list[str] = []
    for value in domains:
        domain = str(value).strip().lower().rstrip(".")
        if not domain or domain == clean_host or domain.endswith(f".{clean_host}"):
            continue
        if domain not in third_party:
            third_party.append(domain)

    trackers: dict[str, list[str]] = {}
    other: list[str] = []
    for domain in third_party:
        category = _category(domain)
        if category is None:
            other.append(domain)
        else:
            trackers.setdefault(category, []).append(domain)
    return PrivacySummary(third_party=third_party, trackers=trackers, other=other)


def build_tracker_check(host: str, scan_data: dict[str, Any]) -> AuditCheck:
    domains = scan_data.get("domains")
    if not isinstance(domains, list) or not domains:
        return AuditCheck(
            id="third_party_trackers",
            category="privacy",
            title="Треті сторони",
            status="unknown",
            details="URLScan не повернув список сторонніх доменів.",
            source="URLScan",
        )

    summary = classify_third_party(host, domains)
    if summary.trackers:
        categories = ", ".join(
            f"{CATEGORY_LABELS.get(category, category)}: {len(items)}"
            for category, items in sorted(summary.trackers.items())
        )
        return AuditCheck(
            id="third_party_trackers",
            category="privacy",
            title="Трекери",
            status="warn",
            details=f"Знайдено трекери — {categories}. Сторонні домени: "
            + ", ".join(summary.third_party[:10])
            + ".",
            source="URLScan",
        )
    if summary.third_party:
        return AuditCheck(
            id="third_party_trackers",
            category="privacy",
            title="Треті сторони",
            status="pass",
            details=f"Знайдено {len(summary.third_party)} сторонніх доменів, "
            "відомих трекерів серед них немає.",
            source="URLScan",
        )
    return AuditCheck(
        id="third_party_trackers",
        category="privacy",
        title="Треті сторони",
        status="pass",
        details="URLScan не показав сторонніх доменів.",
        source="URLScan",
    )


def privacy_notes(
    host: str,
    scan_data: dict[str, Any],
    dns_data: dict[str, Any],
    txt_data: dict[str, Any],
) -> list[str]:
    notes: list[str] = []
    page_info = scan_data.get("page_info")
    if isinstance(page_info, dict):
        asn = page_info.get("asn")
        asn_name = page_info.get("asnname")
        country = page_info.get("country")
        ip = page_info.get("ip")
        server = page_info.get("server")
        if asn or asn_name or ip or country:
            parts = [
                value
                for value in (
                    f"ASN {asn}" if asn else "",
                    str(asn_name) if asn_name else "",
                    f"IP {ip}" if ip else "",
                    f"країна {country}" if country else "",
                    f"server {server}" if server else "",
                )
                if value
            ]
            notes.append("Хостинг/мережа сайту: " + ", ".join(parts) + ".")

    records = dns_data.get("records")
    if isinstance(records, dict):
        ns = records.get("NS")
        if isinstance(ns, list) and ns:
            notes.append("DNS-провайдер (NS): " + ", ".join(str(item) for item in ns[:5]) + ".")
    mx = txt_data.get("mx")
    if isinstance(mx, list) and mx:
        notes.append("Поштовий маршрут (MX): " + ", ".join(str(item) for item in mx[:5]) + ".")

    domains = scan_data.get("domains")
    if isinstance(domains, list) and domains:
        summary = classify_third_party(host, domains)
        if summary.trackers:
            grouped = "; ".join(
                f"{CATEGORY_LABELS.get(category, category)} — " + ", ".join(items[:5])
                for category, items in sorted(summary.trackers.items())
            )
            notes.append("Треті сторони за категоріями: " + grouped + ".")
        if summary.other:
            notes.append("Інші сторонні домени: " + ", ".join(summary.other[:10]) + ".")
    notes.extend(
        [
            "DNS-резолвер бачить, які домени ви запитуєте; провайдер бачить IP, SNI "
            "та обсяг трафіку.",
            "HTTPS приховує вміст, але не завжди приховує hostname; CDN/WAF бачить запити.",
            "Треті скрипти можуть бачити IP, referrer і cookies; обмежуйте їх CSP "
            "і блокувальниками.",
        ]
    )
    return notes
