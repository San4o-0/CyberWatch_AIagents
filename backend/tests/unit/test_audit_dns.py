from app.audit.dns import build_dns_checks


def _by_id(checks):
    return {check.id: check for check in checks}


def test_dns_security_present() -> None:
    data = {
        "found": True,
        "spf": ["v=spf1 include:_spf.example.com ~all"],
        "dmarc": ["v=DMARC1; p=quarantine"],
        "mx": ["10 mail.example.com"],
        "dnssec": True,
    }
    checks = _by_id(build_dns_checks(data))
    assert checks["spf"].status == "pass"
    assert checks["dmarc"].status == "pass"
    assert checks["dnssec"].status == "pass"
    assert checks["mx"].status == "pass"


def test_dns_security_missing() -> None:
    data = {"found": True, "spf": [], "dmarc": [], "mx": [], "dnssec": False}
    checks = _by_id(build_dns_checks(data))
    assert checks["spf"].status == "warn"
    assert checks["dmarc"].status == "warn"
    assert checks["dnssec"].status == "warn"
    assert checks["mx"].status == "warn"


def test_no_dns_data() -> None:
    checks = build_dns_checks(None)
    assert all(check.status == "unknown" for check in checks)
