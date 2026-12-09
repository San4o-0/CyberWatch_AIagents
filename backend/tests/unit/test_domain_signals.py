from app.agent.signals import dns_exists, dns_signals, domain_shape_signals


def ids(signals: list) -> list[str]:  # type: ignore[type-arg]
    return [signal.signal_id for signal in signals]


def test_nxdomain_is_reported_as_missing_domain() -> None:
    data = {"found": False, "domain": "nope.example", "errors": ["nxdomain"]}
    assert dns_exists(data) is False
    assert ids(dns_signals(data)) == ["domain_not_found"]


def test_resolving_domain_has_no_dns_signal() -> None:
    data = {"found": True, "records": {"A": ["93.184.216.34"]}, "errors": []}
    assert dns_exists(data) is True
    assert dns_signals(data) == []


def test_unknown_dns_state_is_not_treated_as_missing() -> None:
    assert dns_exists({"found": False, "errors": ["A:timeout"]}) is None
    assert dns_signals({"found": False, "errors": ["A:timeout"]}) == []


def test_risky_tld_and_phishing_words() -> None:
    signals = domain_shape_signals("free-prize-login.top")
    assert ids(signals) == ["risky_tld", "phishing_keywords"]
    assert signals[1].value["words"] == ["login", "prize"]


def test_brand_lookalike_does_not_duplicate_keyword_signal() -> None:
    assert "phishing_keywords" not in ids(domain_shape_signals("g00gle-login.com"))


def test_plain_domain_has_no_shape_signals() -> None:
    assert domain_shape_signals("example.com") == []
    assert domain_shape_signals("rozetka.com.ua") == []
