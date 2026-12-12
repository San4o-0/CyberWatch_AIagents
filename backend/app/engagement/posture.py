from __future__ import annotations

from urllib.parse import urlsplit

from app.audit.headers import build_header_checks
from app.engagement.tools import GuardedResult
from app.schemas.audit import AuditCheck


def posture_checks(result: GuardedResult) -> list[AuditCheck]:
    """Passive checks over one fetched response; nothing is attacked."""
    checks = build_header_checks(
        {
            "headers": result.headers,
            "cookies": result.set_cookies,
        }
    )
    for check in checks:
        check.source = "engagement"
        check.category = "engagement"

    scheme = urlsplit(result.url).scheme.lower()
    checks.append(
        AuditCheck(
            id="https",
            category="engagement",
            title="HTTPS",
            status="pass" if scheme == "https" else "fail",
            details=(
                "Ціль віддає сторінку через HTTPS."
                if scheme == "https"
                else "Ціль відповіла через HTTP без TLS."
            ),
            source="engagement",
        )
    )
    return checks
