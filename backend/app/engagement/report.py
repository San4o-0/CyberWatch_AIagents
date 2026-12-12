from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from app.enums import RiskLevel
from app.schemas.audit import AuditCheck

Severity = Literal["high", "medium", "low", "info"]

_FIXES: dict[str, str] = {
    "hsts": "Увімкніть Strict-Transport-Security із max-age щонайменше 15552000.",
    "csp": "Додайте Content-Security-Policy без unsafe-inline та unsafe-eval.",
    "frame_options": "Задайте X-Frame-Options: DENY/SAMEORIGIN або CSP frame-ancestors.",
    "content_type_options": "Додайте X-Content-Type-Options: nosniff.",
    "referrer_policy": "Задайте Referrer-Policy: strict-origin-when-cross-origin або суворішу.",
    "permissions_policy": "Обмежте браузерні API через Permissions-Policy.",
    "cookies": "Для кожного cookie додайте Secure, HttpOnly і SameSite.",
    "server_banner": "Приберіть версії технологій із Server та X-Powered-By.",
    "cors": "Не поєднуйте Access-Control-Allow-Origin: * з credentials.",
    "https": "Увімкніть HTTPS і перенаправляйте HTTP на HTTPS.",
}


class EngagementFinding(BaseModel):
    id: str
    check_id: str
    severity: Severity
    title: str
    fix: str
    details: str


class EngagementProbe(BaseModel):
    path: str
    status: int | None = None
    note: str | None = None


class EngagementReport(BaseModel):
    engagement_id: str
    mode: str
    target: str
    final_url: str
    base_status: int
    requests_used: int
    requests_limit: int
    risk_level: RiskLevel
    findings: list[EngagementFinding] = Field(default_factory=list)
    probes: list[EngagementProbe] = Field(default_factory=list)
    ledger_records: int = 0
    ledger_head: str
    limitations: str

    def to_markdown(self) -> str:
        lines = [
            f"# Engagement {self.engagement_id} ({self.mode})",
            "",
            f"Target: {self.target}",
            f"Final URL: {self.final_url} (HTTP {self.base_status})",
            f"Requests: {self.requests_used}/{self.requests_limit}",
            f"Risk: {self.risk_level.value}",
            "",
            "## Findings",
            "",
            "| ID | Severity | Check | Problem | Fix |",
            "|---|---|---|---|---|",
        ]
        for item in self.findings:
            lines.append(
                f"| {item.id} | {item.severity} | {item.check_id} | {item.title} | {item.fix} |"
            )
        if not self.findings:
            lines.append("| — | — | — | Проблем не виявлено. | — |")
        lines.extend(["", "## Probes", ""])
        for probe in self.probes:
            status = "error" if probe.status is None else str(probe.status)
            suffix = f" — {probe.note}" if probe.note else ""
            lines.append(f"- `{probe.path}` → {status}{suffix}")
        lines.extend(
            [
                "",
                f"Ledger: {self.ledger_records} records, head `{self.ledger_head}`",
                "",
                self.limitations,
            ]
        )
        return "\n".join(lines)


def build_findings(checks: list[AuditCheck]) -> list[EngagementFinding]:
    severity_by_status: dict[str, Severity] = {"fail": "medium", "warn": "low"}
    findings: list[EngagementFinding] = []
    for check in checks:
        severity = severity_by_status.get(check.status)
        if severity is None:
            continue
        findings.append(
            EngagementFinding(
                id=f"F-{len(findings) + 1:03d}",
                check_id=check.id,
                severity=severity,
                title=check.title,
                fix=_FIXES.get(check.id, "Перегляньте конфігурацію та виправте знахідку."),
                details=check.details,
            )
        )
    return findings


def risk_from_findings(findings: list[EngagementFinding]) -> RiskLevel:
    severities = {finding.severity for finding in findings}
    if "high" in severities:
        return RiskLevel.HIGH
    if "medium" in severities:
        return RiskLevel.MEDIUM
    if "low" in severities:
        return RiskLevel.LOW
    return RiskLevel.UNKNOWN
