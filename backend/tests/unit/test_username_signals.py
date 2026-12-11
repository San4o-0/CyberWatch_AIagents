from app.agent.explanation import template_report
from app.agent.signals import username_signals
from app.analysis.risk_score import Impact, RiskResult, risk_score
from app.enums import CheckKind, RiskLevel


def account(site: str = "GitHub", *, tags: list[str] | None = None) -> dict[str, object]:
    return {
        "site": site,
        "url": f"https://{site.lower()}.example/{site.lower()}",
        "tags": tags or ["coding"],
        "rank": 10,
    }


def test_username_accounts_are_low_by_default() -> None:
    signals = username_signals(
        {"found": True, "count": 1, "accounts": [account()], "source": "Maigret"}
    )
    assert signals[0].impact is Impact.LOW
    assert signals[0].value["count"] == 1
    assert risk_score(signals, ["Maigret"], []).level is RiskLevel.LOW


def test_username_sensitive_tags_are_medium() -> None:
    signals = username_signals(
        {
            "found": True,
            "count": 1,
            "accounts": [account("Example", tags=["dating"])],
            "source": "Maigret",
        }
    )
    assert signals[0].impact is Impact.MEDIUM
    assert signals[0].value["sensitive_categories"] is True


def test_username_template_has_accounts_and_source() -> None:
    signals = username_signals(
        {
            "found": True,
            "count": 2,
            "accounts": [account("GitHub"), account("Telegram", tags=["messaging"])],
            "source": "Maigret",
        }
    )
    result = RiskResult(
        level=RiskLevel.LOW,
        signals=signals,
        sources_answered=["Maigret"],
        sources_failed=[],
    )
    report = template_report(result, kind=CheckKind.USERNAME)
    assert report.account_source == "Maigret"
    assert report.account_count == 2
    assert [item.site for item in report.accounts] == ["GitHub", "Telegram"]
    assert "нікнейм" in report.summary.lower()
    assert any("акаунт" in item.lower() for item in report.recommendations)
    assert "Maigret" in report.limitations


def test_username_unresolved_networks_are_exposed() -> None:
    signals = username_signals(
        {
            "found": True,
            "count": 1,
            "accounts": [account("GitHub")],
            "unresolved": [{"site": "Instagram", "status": "Login required", "rank": 4}],
            "source": "Maigret",
        }
    )
    result = RiskResult(
        level=RiskLevel.LOW,
        signals=signals,
        sources_answered=["Maigret"],
        sources_failed=[],
    )
    report = template_report(result, kind=CheckKind.USERNAME)
    assert [item.site for item in report.username_unresolved] == ["Instagram"]
    assert report.username_unresolved[0].status == "Login required"


def test_username_with_only_unresolved_networks_still_reports_them() -> None:
    signals = username_signals(
        {
            "found": False,
            "count": 0,
            "accounts": [],
            "unresolved": [{"site": "TikTok", "status": "Rate limited", "rank": 24}],
            "source": "Maigret",
        }
    )
    result = RiskResult(
        level=RiskLevel.LOW,
        signals=signals,
        sources_answered=["Maigret"],
        sources_failed=[],
    )
    report = template_report(result, kind=CheckKind.USERNAME)
    assert report.accounts == []
    assert [item.site for item in report.username_unresolved] == ["TikTok"]


def test_username_template_without_accounts_keeps_source() -> None:
    result = RiskResult(
        level=RiskLevel.LOW,
        signals=[],
        sources_answered=["Maigret"],
        sources_failed=[],
    )
    report = template_report(result, kind=CheckKind.USERNAME)
    assert report.account_source == "Maigret"
    assert report.account_count == 0
    assert report.accounts == []
    assert "не знайдено" in report.summary.lower()
