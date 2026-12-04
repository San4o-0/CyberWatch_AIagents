from app.audit.headers import build_header_checks


def _by_id(checks):
    return {check.id: check for check in checks}


def test_good_headers() -> None:
    security = {
        "headers": {
            "strict-transport-security": "max-age=31536000",
            "content-security-policy": "default-src 'self'",
            "x-frame-options": "DENY",
            "x-content-type-options": "nosniff",
            "referrer-policy": "strict-origin-when-cross-origin",
            "permissions-policy": "camera=()",
            "server": "nginx",
        },
        "cookies": ["session=abc; Secure; HttpOnly; SameSite=Lax"],
    }
    checks = _by_id(build_header_checks(security))
    assert checks["hsts"].status == "pass"
    assert checks["csp"].status == "pass"
    assert checks["frame_options"].status == "pass"
    assert checks["cookies"].status == "pass"
    assert checks["server_banner"].status == "warn"


def test_missing_headers_and_insecure_cookie() -> None:
    security = {
        "headers": {"content-security-policy": "default-src 'self'"},
        "cookies": ["session=abc; Path=/"],
    }
    checks = _by_id(build_header_checks(security))
    assert checks["hsts"].status == "fail"
    assert checks["cookies"].status == "fail"
    assert "Secure" in checks["cookies"].details
    assert checks["server_banner"].status == "pass"


def test_weak_csp_and_cors() -> None:
    security = {
        "headers": {
            "strict-transport-security": "max-age=3600",
            "content-security-policy": "default-src 'self' 'unsafe-inline'",
            "access-control-allow-origin": "*",
            "access-control-allow-credentials": "true",
        },
        "cookies": [],
    }
    checks = _by_id(build_header_checks(security))
    assert checks["hsts"].status == "warn"
    assert checks["csp"].status == "warn"
    assert checks["cors"].status == "fail"


def test_no_security_data_is_unknown() -> None:
    checks = build_header_checks(None)
    assert checks
    assert all(check.status == "unknown" for check in checks)
