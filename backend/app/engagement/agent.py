from __future__ import annotations

from urllib.parse import urljoin, urlsplit, urlunsplit

from app.engagement.ledger import AuditLedger
from app.engagement.posture import posture_checks
from app.engagement.report import (
    EngagementProbe,
    EngagementReport,
    build_findings,
    risk_from_findings,
)
from app.engagement.roe import RulesOfEngagement
from app.engagement.scope import ScopeError
from app.engagement.tools import BudgetExceeded, GuardedHttp, HttpError

LIMITATIONS = (
    "Це scope-bound posture-огляд: заголовки, cookies, HTTPS, robots.txt і security.txt. "
    "Агент не надсилає payload-атаки, не перебирає шляхи, не змінює дані й не виконує "
    "автентифікованих дій. Результат не є повним пентестом і не гарантує відсутності "
    "вразливостей."
)


def _base_url(url: str) -> tuple[str, str]:
    parts = urlsplit(url)
    origin = urlunsplit((parts.scheme, parts.netloc, "/", "", ""))
    path = parts.path or "/"
    base = urlunsplit((parts.scheme, parts.netloc, path, "", ""))
    return origin, base


def _probe_note(path: str, status: int) -> str:
    if path == "/robots.txt":
        return "robots.txt доступний" if status < 400 else "robots.txt не знайдено"
    if path == "/.well-known/security.txt":
        return "security.txt доступний" if status < 400 else "security.txt не знайдено"
    return "перевірено" if status < 400 else "недоступно"


class EngagementAgent:
    """Read-only agent constrained by RoE scope and request budget."""

    def __init__(
        self,
        roe: RulesOfEngagement,
        ledger: AuditLedger,
        http: GuardedHttp,
        *,
        requests_limit: int | None = None,
    ) -> None:
        self.roe = roe
        self.ledger = ledger
        self.http = http
        self.requests_limit = requests_limit or roe.limits.max_requests

    async def run(self, url: str) -> EngagementReport:
        scope = self.roe.scope()
        scope.check(url)  # refuse before the first request
        origin, base = _base_url(url)

        result = await self.http.get(base)

        probes: list[EngagementProbe] = []
        for path in ("/robots.txt", "/.well-known/security.txt"):
            try:
                response = await self.http.get(urljoin(origin, path))
            except ScopeError:
                probes.append(
                    EngagementProbe(path=path, status=None, note="поза scope — запит не надіслано")
                )
            except BudgetExceeded:
                probes.append(
                    EngagementProbe(path=path, status=None, note="бюджет запитів вичерпано")
                )
                break
            except HttpError as exc:
                probes.append(EngagementProbe(path=path, status=None, note=str(exc)))
            else:
                probes.append(
                    EngagementProbe(
                        path=path,
                        status=response.status,
                        note=_probe_note(path, response.status),
                    )
                )

        findings = build_findings(posture_checks(result))
        return EngagementReport(
            engagement_id=self.roe.engagement_id,
            mode=self.roe.mode,
            target=base,
            final_url=result.url,
            base_status=result.status,
            requests_used=self.http.budget.used,
            requests_limit=self.requests_limit,
            risk_level=risk_from_findings(findings),
            findings=findings,
            probes=probes,
            ledger_records=self.ledger.verify(),
            ledger_head=self.ledger.head(),
            limitations=LIMITATIONS,
        )
