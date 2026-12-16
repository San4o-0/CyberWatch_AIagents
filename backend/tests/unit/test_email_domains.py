import pytest

from app.agent.signals import email_domain_signals
from app.analysis.email_domains import is_disposable, provider_lookalike


def ids(domain: str, dns: dict | None = None) -> list[str]:  # type: ignore[type-arg]
    return [signal.signal_id for signal in email_domain_signals(domain, dns)]


@pytest.mark.parametrize(
    ("domain", "provider"),
    [
        ("gmaii.com", "gmail.com"),
        ("gmail.co", "gmail.com"),
        ("ukr.nett", "ukr.net"),
        ("hotmall.com", "hotmail.com"),
    ],
)
def test_provider_lookalikes(domain: str, provider: str) -> None:
    assert provider_lookalike(domain) == provider


@pytest.mark.parametrize("domain", ["gmail.com", "mail.com", "life.com", "example.com", "i.ua"])
def test_real_or_unrelated_domains_are_not_lookalikes(domain: str) -> None:
    assert provider_lookalike(domain) is None


@pytest.mark.parametrize(
    "domain", ["gmail.com", "Gmail.com", "outlook.com", "hotmail.com", "ukr.net"]
)
def test_known_mail_providers_raise_no_domain_signals(domain: str) -> None:
    """Regression: gmail.com was reported as a look-alike of google.com."""
    assert ids(domain) == []


def test_disposable_domain() -> None:
    assert is_disposable("Mailinator.com")
    assert ids("mailinator.com") == ["email_disposable"]


def test_missing_domain_and_missing_mx() -> None:
    assert ids("nope-zz91.com", {"found": False, "errors": ["nxdomain"]}) == [
        "email_domain_missing"
    ]
    no_mx = {"found": True, "records": {"A": ["1.2.3.4"], "MX": [], "NS": []}, "errors": []}
    assert ids("site-only.com", no_mx) == ["email_no_mx"]


def test_mx_timeout_is_not_reported_as_missing_mx() -> None:
    dns = {"found": True, "records": {"A": ["1.2.3.4"], "MX": []}, "errors": ["MX:timeout"]}
    assert ids("slow-dns.com", dns) == []


def test_healthy_domain_has_no_signals() -> None:
    dns = {
        "found": True,
        "records": {"A": ["1.2.3.4"], "MX": [{"preference": 10, "exchange": "mx.example.com"}]},
        "errors": [],
    }
    assert ids("company.com", dns) == []


def test_brand_lookalike_mail_domain() -> None:
    assert "email_domain_lookalike" in ids("privatbank-support.com")
