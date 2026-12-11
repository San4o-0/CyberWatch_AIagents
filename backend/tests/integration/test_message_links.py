from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.collection import MESSAGE_BUDGET_WARNING, ToolCaller, collect_message
from app.agent.loop import AgentRunner
from app.enums import RiskLevel, RunStatus
from tests.integration.test_agent import FakeHub, _public_host, make_user  # noqa: F401


def fresh_domain_responses() -> dict[str, Any]:
    registered = (datetime.now(UTC) - timedelta(days=3)).isoformat()
    return {
        "vt_url_report": {"found": False},
        "urlscan_search": {"found": False},
        "vt_domain_report": {"found": False},
        "domain_rdap": {"found": True, "registered_at": registered},
    }


async def test_fresh_domain_in_sms_raises_risk(db_session: AsyncSession) -> None:
    user = await make_user(db_session, "sms-fresh@example.com")
    hub = FakeHub(fresh_domain_responses())
    text = (
        "Терміново! Ваш рахунок буде заблоковано. "
        "Перейдіть за посиланням https://secure-pay.example/login і введіть пароль."
    )
    response = await AgentRunner(hub=hub).run(db_session, user.id, text)

    assert response.report is not None
    assert response.report.risk_level is RiskLevel.HIGH
    assert any(finding.signal_id == "domain_new" for finding in response.report.findings)
    for tool in ("vt_url_report", "urlscan_search", "vt_domain_report", "domain_rdap"):
        assert hub.count(tool) == 1


async def test_three_links_stay_within_call_budget() -> None:
    hub = FakeHub(fresh_domain_responses())
    text = (
        "Терміново оплатіть доставку: https://one.example/pay, https://two.example/pay "
        "або https://three.example/pay"
    )
    collected = await collect_message(text, ToolCaller(hub, None, max_calls=8))

    external = [call for call in hub.calls if not call[0].endswith("_configured")]
    assert len(external) == 8
    assert hub.count("vt_url_report") == 3
    assert hub.count("urlscan_search") == 3
    assert MESSAGE_BUDGET_WARNING in collected.warnings
    assert collected.status is RunStatus.AWAITING_CONSENT


async def test_links_on_same_domain_are_checked_once() -> None:
    hub = FakeHub(fresh_domain_responses())
    text = (
        "Терміново підтвердіть дані: https://pay.example/a і https://pay.example/b, "
        "інакше рахунок заблоковано"
    )
    collected = await collect_message(text, ToolCaller(hub, None, max_calls=8))

    assert hub.count("vt_url_report") == 2
    assert hub.count("urlscan_search") == 1
    assert hub.count("vt_domain_report") == 1
    assert hub.count("domain_rdap") == 1
    assert [proposal.args["url"] for proposal in collected.consents] == [
        "https://pay.example/a",
        "https://pay.example/b",
    ]
    assert MESSAGE_BUDGET_WARNING not in collected.warnings


async def test_missing_domain_is_reported_clearly() -> None:
    from app.agent.collection import collect_domain

    hub = FakeHub(
        {
            "vt_domain_report": {"found": False},
            "domain_rdap": {"found": False},
            "domain_dns": {
                "found": False,
                "domain": "no-such-brand-xyz.com",
                "errors": ["nxdomain"],
            },
        }
    )
    collected = await collect_domain("no-such-brand-xyz.com", ToolCaller(hub, None, max_calls=8))

    assert "domain_not_found" in [signal.signal_id for signal in collected.signals]
    assert "DNS" in collected.sources_answered
    assert not any(warning.startswith("DNS:") for warning in collected.warnings)


async def test_email_on_missing_domain_is_medium_risk() -> None:
    from app.agent.collection import collect_email
    from app.analysis.risk_score import risk_score
    from app.enums import RiskLevel

    hub = FakeHub(
        {
            "hibp_breaches": {"found": False, "count": 0, "breaches": []},
            "domain_dns": {"found": False, "domain": "nope-zz91.com", "errors": ["nxdomain"]},
        }
    )
    collected = await collect_email("user@nope-zz91.com", ToolCaller(hub, None, max_calls=8))
    risk = risk_score(collected.signals, collected.sources_answered, collected.sources_failed)

    assert risk.level is RiskLevel.MEDIUM
    assert "email_domain_missing" in [signal.signal_id for signal in risk.signals]
    assert all(
        call[1].get("domain") == "nope-zz91.com" for call in hub.calls if call[0] == "domain_dns"
    )
    assert "user@nope-zz91.com" not in str([signal.value for signal in risk.signals])


async def test_missing_domain_hides_certificate_noise() -> None:
    from app.agent.collection import collect_domain

    hub = FakeHub(
        {
            "vt_domain_report": {"found": True, "last_https_certificate": None},
            "domain_rdap": {"found": False},
            "domain_dns": {"found": False, "errors": ["nxdomain"]},
        }
    )
    collected = await collect_domain("ghost-domain-zz.com", ToolCaller(hub, None, max_calls=8))
    signal_ids = [signal.signal_id for signal in collected.signals]
    assert "domain_not_found" in signal_ids
    assert "https_certificate" not in signal_ids


async def test_no_scan_consent_for_a_domain_that_does_not_exist() -> None:
    from app.agent.collection import collect_url

    hub = FakeHub(
        {
            "vt_url_report": {"found": False},
            "urlscan_search": {"found": False},
            "vt_domain_report": {"found": False},
            "domain_rdap": {"found": False},
            "domain_dns": {"found": False, "domain": "privat-bank24.com", "errors": ["nxdomain"]},
        }
    )
    collected = await collect_url(
        "http://privat-bank24.com/login", ToolCaller(hub, None, max_calls=8)
    )

    assert collected.consents == []
    assert collected.status is not RunStatus.AWAITING_CONSENT
    assert "domain_not_found" in [signal.signal_id for signal in collected.signals]


def test_message_keeps_consent_only_for_links_that_exist() -> None:
    from app.agent.collection import Collected, ConsentProposal, finish_status
    from app.analysis.risk_score import Impact, RiskSignal
    from app.enums import CheckKind

    collected = Collected(
        kind=CheckKind.MESSAGE,
        target_display="повідомлення",
        target_hash="hash",
        signals=[
            RiskSignal("domain_not_found", "DNS", Impact.LOW, {"domain": "ghost-bank.example"})
        ],
        sources_answered=["message_cues"],
        consents=[
            ConsentProposal("vt_submit_url", {"url": url}, url)
            for url in ("https://ghost-bank.example/pay", "https://real-shop.example/pay")
        ],
    )
    finish_status(collected)

    assert [proposal.args["url"] for proposal in collected.consents] == [
        "https://real-shop.example/pay"
    ]
    assert collected.status is RunStatus.AWAITING_CONSENT


async def test_no_consent_for_a_service_without_key() -> None:
    from app.agent.collection import collect_url

    responses = fresh_domain_responses()
    responses["urlscan_configured"] = {"configured": False}
    responses["vt_configured"] = {"configured": True}
    hub = FakeHub(responses)
    collected = await collect_url("https://one.example/pay", ToolCaller(hub, None, max_calls=8))

    assert [proposal.tool for proposal in collected.consents] == ["vt_submit_url"]
