from app.agent.explanation import template_report
from app.agent.signals import hibp_signals
from app.analysis.risk_score import Impact, RiskResult, risk_score
from app.enums import CheckKind, RiskLevel


def breach(
    name: str = "Example",
    *,
    data_classes: list[str] | None = None,
    verified: bool = True,
    sensitive: bool = False,
    spam: bool = False,
) -> dict[str, object]:
    return {
        "name": name,
        "breach_date": "2025-01-01",
        "data_classes": data_classes or ["Email addresses"],
        "is_verified": verified,
        "is_sensitive": sensitive,
        "is_spam_list": spam,
    }


def test_verified_password_breach_is_high() -> None:
    signals = hibp_signals({"found": True, "breaches": [breach(data_classes=["Passwords"])]})
    assert signals[0].impact is Impact.HIGH
    assert signals[0].value["has_credentials"] is True
    result = risk_score(signals, ["HIBP"], [])
    assert result.level is RiskLevel.HIGH


def test_unverified_password_breach_is_medium() -> None:
    signals = hibp_signals(
        {"found": True, "breaches": [breach(data_classes=["Passwords"], verified=False)]}
    )
    assert signals[0].impact is Impact.MEDIUM


def test_financial_breach_is_medium() -> None:
    signals = hibp_signals({"found": True, "breaches": [breach(data_classes=["Credit cards"])]})
    assert signals[0].impact is Impact.MEDIUM
    assert signals[0].value["has_financial"] is True


def test_email_only_breach_is_low() -> None:
    signals = hibp_signals({"found": True, "breaches": [breach(data_classes=["Email addresses"])]})
    assert signals[0].impact is Impact.LOW


def test_spam_list_is_low() -> None:
    signals = hibp_signals(
        {"found": True, "breaches": [breach(data_classes=["Passwords"], spam=True)]}
    )
    assert signals[0].impact is Impact.LOW


def test_no_breaches() -> None:
    assert hibp_signals({"found": False, "breaches": []}) == []


def test_reported_total_is_used_for_count() -> None:
    signals = hibp_signals(
        {
            "found": True,
            "count": 216,
            "breaches": [breach(data_classes=["Passwords"])],
        }
    )
    assert signals[0].value["count"] == 216


def test_source_is_reported_in_findings() -> None:
    signals = hibp_signals(
        {
            "found": True,
            "source": "XposedOrNot",
            "breaches": [breach(name="Example", data_classes=["Passwords"])],
        }
    )
    result = RiskResult(
        level=RiskLevel.HIGH,
        signals=signals,
        sources_answered=["XposedOrNot"],
        sources_failed=[],
    )
    report = template_report(result, kind=CheckKind.EMAIL)
    assert signals[0].source == "XposedOrNot"
    assert all(finding.source == "XposedOrNot" for finding in report.findings)
    assert "XposedOrNot" in report.limitations


def test_email_template_has_breach_details() -> None:
    signals = hibp_signals(
        {
            "found": True,
            "breaches": [breach(name="Example", data_classes=["Passwords", "Email addresses"])],
        }
    )
    result = RiskResult(
        level=RiskLevel.HIGH,
        signals=signals,
        sources_answered=["HIBP"],
        sources_failed=[],
    )
    report = template_report(result, kind=CheckKind.EMAIL)
    assert report.risk_level is RiskLevel.HIGH
    assert any("Example" in finding.text for finding in report.findings)
    assert any("паролі" in recommendation for recommendation in report.recommendations)
    assert "HIBP" in report.limitations
    assert report.breach_source == "HIBP"
    assert report.breach_count == 1
    assert report.breaches[0].name == "Example"
    assert report.breaches[0].data_classes == ["Passwords", "Email addresses"]


def test_email_template_keeps_breach_context_fields() -> None:
    item = breach(name="Example", data_classes=["Email addresses", "Passwords"])
    item.update(
        {
            "title": "Example Shop",
            "domain": "example.com",
            "added_date": "2025-02-01",
            "description": "Customer records were exposed.",
            "disclosure_url": "https://example.com/security",
            "attribution": "Example Security Team",
            "is_malware": False,
            "is_fabricated": False,
            "is_retired": True,
            "is_subscription_free": True,
            "industry": "Retail",
        }
    )
    signals = hibp_signals({"found": True, "breaches": [item]})
    result = RiskResult(
        level=RiskLevel.HIGH,
        signals=signals,
        sources_answered=["HIBP"],
        sources_failed=[],
    )
    report = template_report(result, kind=CheckKind.EMAIL)
    breach_item = report.breaches[0]
    assert breach_item.title == "Example Shop"
    assert breach_item.domain == "example.com"
    assert breach_item.added_date == "2025-02-01"
    assert breach_item.description == "Customer records were exposed."
    assert breach_item.disclosure_url == "https://example.com/security"
    assert breach_item.attribution == "Example Security Team"
    assert breach_item.is_retired is True
    assert breach_item.is_subscription_free is True
    assert breach_item.industry == "Retail"


def test_email_template_without_breaches_keeps_source() -> None:
    result = RiskResult(
        level=RiskLevel.LOW,
        signals=[],
        sources_answered=["XposedOrNot"],
        sources_failed=[],
    )
    report = template_report(result, kind=CheckKind.EMAIL)
    assert report.breach_source == "XposedOrNot"
    assert report.breach_count == 0
    assert report.breaches == []
