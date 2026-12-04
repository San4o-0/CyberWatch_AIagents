from datetime import UTC, datetime, timedelta

from app.audit.tls import build_tls_checks


def _iso(days: int) -> str:
    return (datetime.now(UTC) + timedelta(days=days)).isoformat()


def test_http_is_fail() -> None:
    checks = build_tls_checks("http", None)
    assert checks[0].id == "https"
    assert checks[0].status == "fail"


def test_valid_certificate() -> None:
    checks = build_tls_checks(
        "https",
        {"not_before": _iso(-30), "not_after": _iso(200), "issuer": {"CN": "Example CA"}},
    )
    by_id = {check.id: check for check in checks}
    assert by_id["https"].status == "pass"
    assert by_id["certificate"].status == "pass"
    assert "Example CA" in by_id["certificate"].details


def test_expiring_certificate() -> None:
    checks = build_tls_checks(
        "https",
        {"not_before": _iso(-30), "not_after": _iso(10)},
    )
    by_id = {check.id: check for check in checks}
    assert by_id["certificate"].status == "warn"


def test_expired_certificate() -> None:
    checks = build_tls_checks(
        "https",
        {"not_before": _iso(-500), "not_after": _iso(-1)},
    )
    by_id = {check.id: check for check in checks}
    assert by_id["certificate"].status == "fail"
