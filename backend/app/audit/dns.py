from __future__ import annotations

from typing import Any

from app.schemas.audit import AuditCheck, CheckStatus


def _check(check_id: str, title: str, status: CheckStatus, details: str) -> AuditCheck:
    return AuditCheck(
        id=check_id,
        category="dns",
        title=title,
        status=status,
        details=details,
        source="domain-mcp",
    )


def build_dns_checks(data: dict[str, Any] | None) -> list[AuditCheck]:
    if not data or not data.get("found"):
        return [
            _check("spf", "SPF", "unknown", "Немає даних DNS для перевірки SPF."),
            _check("dmarc", "DMARC", "unknown", "Немає даних DNS для перевірки DMARC."),
            _check("dnssec", "DNSSEC", "unknown", "Немає даних DNS для перевірки DNSSEC."),
            _check("mx", "MX-записи", "unknown", "Немає даних DNS для перевірки MX."),
        ]

    spf = data.get("spf")
    spf_records = [str(item) for item in spf] if isinstance(spf, list) else []
    if spf_records:
        checks = [_check("spf", "SPF", "pass", f"SPF знайдено: {spf_records[0][:200]}.")]
    else:
        checks = [_check("spf", "SPF", "warn", "SPF-запис не знайдено.")]

    dmarc = data.get("dmarc")
    dmarc_records = [str(item) for item in dmarc] if isinstance(dmarc, list) else []
    if dmarc_records:
        checks.append(
            _check("dmarc", "DMARC", "pass", f"DMARC знайдено: {dmarc_records[0][:200]}.")
        )
    else:
        checks.append(_check("dmarc", "DMARC", "warn", "DMARC-запис не знайдено."))

    dnssec = data.get("dnssec")
    if dnssec is True:
        checks.append(_check("dnssec", "DNSSEC", "pass", "DNSKEY/DS-записи знайдено."))
    elif dnssec is False:
        checks.append(_check("dnssec", "DNSSEC", "warn", "DNSSEC не виявлено."))
    else:
        checks.append(_check("dnssec", "DNSSEC", "unknown", "Не вдалося визначити DNSSEC."))

    mx = data.get("mx")
    mx_records = [str(item) for item in mx] if isinstance(mx, list) else []
    if mx_records:
        checks.append(_check("mx", "MX-записи", "pass", f"MX: {', '.join(mx_records[:5])}."))
    else:
        checks.append(
            _check(
                "mx", "MX-записи", "warn", "MX-записи не знайдено; домен може не приймати пошту."
            )
        )
    return checks
