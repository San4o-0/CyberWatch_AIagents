from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from app.engagement.agent import EngagementAgent
from app.engagement.cli import main
from app.engagement.ledger import AuditLedger, RequestBudget
from app.engagement.report import build_findings, risk_from_findings
from app.engagement.roe import DEFAULT_SECRET_ENV, RulesOfEngagement, load_roe
from app.engagement.scope import PUBLIC_IP, Scope
from app.engagement.tools import GuardedHttp
from app.enums import RiskLevel
from app.schemas.audit import AuditCheck

# Relative to the real clock: the CLI checks the RoE window against the current time, so a
# fixed date here would make the out-of-scope test fail with «RoE has expired» a day later.
NOW = datetime.now(UTC).replace(microsecond=0)


def make_roe(targets: list[str], *, mode: str = "lab") -> RulesOfEngagement:
    return RulesOfEngagement.model_validate(
        {
            "engagement_id": "CW-AGENT-001",
            "operator": "Tester",
            "authorized_by": "CTO",
            "issued_at": (NOW - timedelta(days=1)).isoformat(),
            "expires_at": (NOW + timedelta(days=1)).isoformat(),
            "mode": mode,
            "targets": targets,
            "limits": {"max_requests": 10, "requests_per_second": 1000},
        }
    )


def handler(request: httpx.Request) -> httpx.Response:
    if request.url.path == "/robots.txt":
        return httpx.Response(200, content=b"User-agent: *\n")
    if request.url.path == "/.well-known/security.txt":
        return httpx.Response(404)
    return httpx.Response(
        200,
        headers={"Server": "nginx/1.25", "Set-Cookie": "sid=1"},
        content=b"<html>ok</html>",
    )


async def test_agent_produces_scoped_report(tmp_path: Path) -> None:
    roe = make_roe([PUBLIC_IP])
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    budget = RequestBudget(10, 1000)
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    http = GuardedHttp(Scope([PUBLIC_IP]), budget, ledger, client=client)
    async with http:
        report = await EngagementAgent(roe, ledger, http).run(f"https://{PUBLIC_IP}/")

    assert report.base_status == 200
    assert report.requests_used == 3
    assert report.requests_limit == 10
    assert report.risk_level is RiskLevel.MEDIUM
    assert {finding.check_id for finding in report.findings} >= {"hsts", "cookies", "csp"}
    assert len(report.probes) >= 2
    assert report.probes[0].status == 200
    assert report.ledger_records > 0
    assert ledger.verify() == report.ledger_records
    assert "Ledger:" in report.to_markdown()


async def test_agent_refuses_target_outside_scope(tmp_path: Path) -> None:
    roe = make_roe([PUBLIC_IP])
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    budget = RequestBudget(10, 1000)
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    http = GuardedHttp(Scope([PUBLIC_IP]), budget, ledger, client=client)
    with pytest.raises(Exception, match="outside the engagement scope"):
        await EngagementAgent(roe, ledger, http).run("https://example.com/")
    assert budget.used == 0


def test_findings_are_sorted_and_risk_follows_severity() -> None:
    checks = [
        AuditCheck(
            id="hsts",
            category="engagement",
            title="HSTS",
            status="fail",
            details="d",
            source="engagement",
        ),
        AuditCheck(
            id="cookies",
            category="engagement",
            title="Cookies",
            status="pass",
            details="d",
            source="engagement",
        ),
        AuditCheck(
            id="csp",
            category="engagement",
            title="CSP",
            status="fail",
            details="d",
            source="engagement",
        ),
    ]
    findings = build_findings(checks)
    assert [item.id for item in findings] == ["F-001", "F-002"]
    assert risk_from_findings(findings) is RiskLevel.MEDIUM
    assert risk_from_findings([]) is RiskLevel.UNKNOWN


def test_sign_and_verify_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(DEFAULT_SECRET_ENV, "cli-test-secret")
    source = tmp_path / "roe.json"
    payload: dict[str, Any] = make_roe(["example.com"], mode="live").model_dump(mode="json")
    source.write_text(json.dumps(payload), encoding="utf-8")
    signed = tmp_path / "roe.signed.json"

    assert main(["sign", "--roe", str(source), "--out", str(signed)]) == 0
    loaded = load_roe(signed, now=NOW)
    assert loaded.signature is not None

    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    ledger.append("test", path="ok")
    assert main(["verify-ledger", "--ledger", str(ledger.path)]) == 0
    assert "ok" in capfd.readouterr().out


def test_run_refuses_out_of_scope(tmp_path: Path, capfd: pytest.CaptureFixture[str]) -> None:
    roe_path = tmp_path / "roe.json"
    roe_path.write_text(
        json.dumps(make_roe(["example.com"]).model_dump(mode="json")), encoding="utf-8"
    )
    code = main(
        [
            "run",
            "--roe",
            str(roe_path),
            "--url",
            "https://not-in-scope.test/",
            "--ledger",
            str(tmp_path / "ledger.jsonl"),
        ]
    )
    assert code == 2
    assert "outside the engagement scope" in capfd.readouterr().err


def test_scope_allows_only_listed_host() -> None:
    scope = Scope(["example.com"])
    assert scope.allows("https://example.com/") is True
    assert scope.allows("https://payments.example.com/") is False
