from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from app.schemas.audit import AuditCheck, CheckStatus


def _parse(value: Any) -> datetime | None:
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


def _check(check_id: str, title: str, status: CheckStatus, details: str) -> AuditCheck:
    return AuditCheck(
        id=check_id,
        category="tls",
        title=title,
        status=status,
        details=details,
        source="VirusTotal",
    )


def build_tls_checks(
    scheme: str,
    certificate: dict[str, Any] | None,
) -> list[AuditCheck]:
    checks: list[AuditCheck] = []
    if scheme != "https":
        checks.append(
            _check(
                "https",
                "HTTPS",
                "fail",
                "Сайт відкривається через HTTP; трафік не захищений TLS.",
            )
        )
        return checks

    checks.append(_check("https", "HTTPS", "pass", "Сайт використовує HTTPS."))
    if not isinstance(certificate, dict):
        checks.append(
            _check(
                "certificate",
                "HTTPS-сертифікат",
                "unknown",
                "VirusTotal не повернув дані сертифіката.",
            )
        )
        return checks

    not_after = _parse(certificate.get("not_after"))
    not_before = _parse(certificate.get("not_before"))
    issuer = certificate.get("issuer")
    issuer_name = ""
    if isinstance(issuer, dict):
        issuer_name = str(issuer.get("CN") or issuer.get("O") or "")
    now = datetime.now(UTC)
    if not_after is not None:
        days_left = (not_after - now).days
        if days_left < 0:
            checks.append(
                _check(
                    "certificate",
                    "HTTPS-сертифікат",
                    "fail",
                    f"Сертифікат прострочений {abs(days_left)} днів тому.",
                )
            )
        elif days_left < 30:
            checks.append(
                _check(
                    "certificate",
                    "HTTPS-сертифікат",
                    "warn",
                    f"Сертифікат спливає через {days_left} днів.",
                )
            )
        else:
            checks.append(
                _check(
                    "certificate",
                    "HTTPS-сертифікат",
                    "pass",
                    f"Сертифікат дійсний ще {days_left} днів"
                    + (f", видавець: {issuer_name}." if issuer_name else "."),
                )
            )
    if not_before is not None and (now - not_before).days < 7:
        checks.append(
            _check(
                "certificate_age",
                "Вік сертифіката",
                "warn",
                "Сертифікат видано менше 7 днів тому.",
            )
        )
    return checks
