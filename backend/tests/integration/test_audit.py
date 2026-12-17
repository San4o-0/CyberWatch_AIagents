from __future__ import annotations

from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit.runner import AuditRefusedError, AuditRunner, _ensure_public_url
from app.config import settings
from app.db.models import SiteAudit, User
from app.enums import RiskLevel, RunStatus
from app.mcp_client.client import ToolResult
from app.services.auth import hash_password


class FakeHub:
    def __init__(self, responses: dict[str, Any]) -> None:
        self.responses = responses
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def call(self, tool: str, args: dict[str, Any]) -> ToolResult:
        self.calls.append((tool, args))
        value = self.responses.get(tool)
        if value is None:
            return ToolResult(ok=False, error_code="unavailable", error_message="not configured")
        if isinstance(value, ToolResult):
            return value
        return ToolResult(ok=True, data=value)


@pytest.fixture(autouse=True)
def _public_host(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_public(host: str) -> bool:
        return True

    monkeypatch.setattr("app.audit.runner.host_is_public", fake_public)


def responses() -> dict[str, Any]:
    return {
        "vt_url_report": {
            "found": True,
            "malicious": 0,
            "suspicious": 0,
            "harmless": 60,
        },
        "urlscan_search": {
            "found": True,
            "results": [
                {
                    "uuid": "11111111-1111-1111-1111-111111111111",
                    "malicious": False,
                }
            ],
        },
        "urlscan_result": {
            "ready": True,
            "malicious": False,
            "security": {
                "status_code": 200,
                "headers": {
                    "content-security-policy": "default-src 'self'",
                    "x-frame-options": "DENY",
                    "x-content-type-options": "nosniff",
                    "referrer-policy": "strict-origin-when-cross-origin",
                    "permissions-policy": "camera=()",
                },
                "cookies": ["session=abc; Path=/"],
            },
            "domains": ["example.com", "analytics.google-analytics.com"],
            "ips": ["93.184.216.34"],
            "urls": ["https://example.com/search?q=test"],
            "page_info": {
                "asn": "AS15133",
                "asnname": "Edgecast Inc.",
                "country": "US",
                "ip": "93.184.216.34",
            },
        },
        "vt_domain_report": {
            "found": True,
            "creation_date": "2015-01-01T00:00:00Z",
            "last_https_certificate": {
                "not_before": "2025-01-01T00:00:00Z",
                "not_after": "2027-01-01T00:00:00Z",
                "issuer": {"CN": "Example CA"},
            },
        },
        "domain_rdap": {"found": True, "registered_at": "2015-01-01T00:00:00Z"},
        "domain_dns": {
            "found": True,
            "records": {"A": ["93.184.216.34"], "NS": ["ns1.example.com"]},
        },
        "domain_txt": {
            "found": True,
            "spf": ["v=spf1 -all"],
            "dmarc": [],
            "mx": ["10 mail.example.com"],
            "dnssec": False,
        },
    }


async def make_user(session: AsyncSession, email: str = "audit@example.com") -> User:
    user = User(email=email, password_hash=hash_password("StrongPass123!"))
    session.add(user)
    await session.commit()
    await session.refresh(user)
    return user


async def test_audit_report(db_session: AsyncSession) -> None:
    user = await make_user(db_session)
    hub = FakeHub(responses())
    result = await AuditRunner(hub=hub).run(db_session, user.id, "https://example.com")
    assert result.status is RunStatus.COMPLETED
    assert result.report is not None
    assert result.report.risk_level is RiskLevel.MEDIUM
    checks = {check.id: check for check in result.report.checks}
    assert checks["hsts"].status == "fail"
    assert checks["cookies"].status == "fail"
    assert checks["dmarc"].status == "warn"
    assert checks["third_party_trackers"].status == "warn"
    assert "SQLi" in result.report.limitations
    assert result.report.potential_inputs
    assert result.report.privacy
    assert any("AS15133" in item for item in result.report.privacy)
    assert any("ns1.example.com" in item for item in result.report.privacy)
    assert any("аналітика" in check.details for check in result.report.checks)

    audits = (await db_session.scalars(select(SiteAudit).where(SiteAudit.user_id == user.id))).all()
    assert len(audits) == 1
    assert audits[0].risk_level == "medium"


async def test_internal_audit_is_refused(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings, "allow_local_targets", False)
    user = await make_user(db_session, "refuse-audit@example.com")
    hub = FakeHub({})
    with pytest.raises(AuditRefusedError):
        await AuditRunner(hub=hub).run(db_session, user.id, "http://127.0.0.1/admin")
    assert hub.calls == []


async def test_local_audit_target_is_allowed_when_enabled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "allow_local_targets", True)
    for value in ("http://localhost:5173/", "http://192.168.1.20/", "http://dev.local:3000/"):
        normalized = await _ensure_public_url(value)
        assert normalized.url == value


async def test_metadata_audit_target_is_always_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "allow_local_targets", True)
    with pytest.raises(AuditRefusedError):
        await _ensure_public_url("http://169.254.169.254/latest/meta-data/")


async def test_audit_urlscan_requires_consent(db_session: AsyncSession) -> None:
    user = await make_user(db_session, "no-consent-audit@example.com")
    data = responses()
    data["urlscan_search"] = {"found": False, "results": []}
    data["urlscan_submit"] = {
        "submitted": True,
        "uuid": "11111111-1111-1111-1111-111111111111",
    }
    hub = FakeHub(data)
    result = await AuditRunner(hub=hub).run(db_session, user.id, "https://example.com")
    assert result.status is RunStatus.PARTIAL
    assert result.scan_result is None
    assert all(tool != "urlscan_submit" for tool, _ in hub.calls)


async def test_audit_urlscan_with_consent(db_session: AsyncSession) -> None:
    user = await make_user(db_session, "consent-audit@example.com")
    data = responses()
    data["urlscan_search"] = {"found": False, "results": []}
    data["urlscan_submit"] = {
        "submitted": True,
        "uuid": "11111111-1111-1111-1111-111111111111",
    }
    hub = FakeHub(data)
    result = await AuditRunner(hub=hub).run(
        db_session,
        user.id,
        "https://example.com",
        allow_urlscan=True,
    )
    assert result.status is RunStatus.COMPLETED
    assert result.scan_result is not None
    assert result.scan_result["security"]["headers"]["content-security-policy"]
    assert any(tool == "urlscan_submit" for tool, _ in hub.calls)
    assert result.report is not None
    assert any(check.id == "csp" and check.status == "pass" for check in result.report.checks)


async def register(client: AsyncClient, email: str) -> str:
    response = await client.post(
        "/auth/register", json={"email": email, "password": "StrongPass123!"}
    )
    assert response.status_code == 201, response.text
    return response.json()["access_token"]


async def test_audit_api(
    api_client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hub = FakeHub(responses())
    monkeypatch.setattr("app.audit.runner.mcp_hub", hub)
    token = await register(api_client, "audit-api@example.com")
    headers = {"Authorization": f"Bearer {token}"}
    response = await api_client.post("/audit", headers=headers, json={"url": "https://example.com"})
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["status"] == "completed"
    assert payload["report"]["risk_level"] == "medium"
    audit_id = payload["audit_id"]

    listing = await api_client.get("/audits", headers=headers)
    assert listing.status_code == 200
    assert len(listing.json()) == 1

    detail = await api_client.get(f"/audits/{audit_id}", headers=headers)
    assert detail.status_code == 200
    assert detail.json()["report"]["checks"]

    deleted = await api_client.delete(f"/audits/{audit_id}", headers=headers)
    assert deleted.status_code == 204
    assert (await api_client.get(f"/audits/{audit_id}", headers=headers)).status_code == 404


@pytest.mark.parametrize(("configured", "expected"), [(True, True), (False, False), (None, False)])
async def test_audit_options_report_urlscan_key(
    api_client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    configured: bool | None,
    expected: bool,
) -> None:
    from app.api import audit as audit_api

    data = {} if configured is None else {"urlscan_configured": {"configured": configured}}
    monkeypatch.setattr(audit_api, "mcp_hub", FakeHub(data))
    token = (
        await api_client.post(
            "/auth/register", json={"email": "audit-opts@example.com", "password": "StrongPass123!"}
        )
    ).json()["access_token"]

    response = await api_client.get("/audit/options", headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 200
    assert response.json() == {"urlscan": expected}
