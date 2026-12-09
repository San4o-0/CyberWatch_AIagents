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

    assert len(hub.calls) == 8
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
