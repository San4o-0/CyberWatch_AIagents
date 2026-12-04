from __future__ import annotations

from typing import Any

from app.schemas.audit import AuditCheck, CheckStatus

_HEADER_SPECS: tuple[tuple[str, str, str], ...] = (
    ("hsts", "strict-transport-security", "HSTS"),
    ("csp", "content-security-policy", "Content-Security-Policy"),
    ("frame_options", "x-frame-options", "X-Frame-Options"),
    ("content_type_options", "x-content-type-options", "X-Content-Type-Options"),
    ("referrer_policy", "referrer-policy", "Referrer-Policy"),
    ("permissions_policy", "permissions-policy", "Permissions-Policy"),
)


def _header_map(security: dict[str, Any]) -> dict[str, str]:
    raw = security.get("headers")
    if not isinstance(raw, dict):
        return {}
    result: dict[str, str] = {}
    for key, value in raw.items():
        if isinstance(value, list):
            result[str(key).lower()] = "; ".join(str(item) for item in value)
        else:
            result[str(key).lower()] = str(value)
    return result


def _check(check_id: str, title: str, status: CheckStatus, details: str) -> AuditCheck:
    return AuditCheck(
        id=check_id,
        category="headers",
        title=title,
        status=status,
        details=details,
        source="URLScan",
    )


def _cookie_checks(security: dict[str, Any]) -> list[AuditCheck]:
    raw = security.get("cookies")
    cookies = [str(item) for item in raw] if isinstance(raw, list) else []
    if not cookies:
        return [
            _check(
                "cookies",
                "Прапорці cookies",
                "unknown",
                "URLScan не повернув Set-Cookie; перевірити прапорці неможливо.",
            )
        ]

    problems: list[str] = []
    for cookie in cookies:
        parts = [part.strip() for part in cookie.split(";") if part.strip()]
        name = parts[0].split("=", 1)[0] if parts else "cookie"
        flags = {part.lower() for part in parts[1:]}
        missing: list[str] = []
        if "secure" not in flags:
            missing.append("Secure")
        if "httponly" not in flags:
            missing.append("HttpOnly")
        if not any(flag.startswith("samesite=") for flag in flags):
            missing.append("SameSite")
        if missing:
            problems.append(f"{name}: немає {', '.join(missing)}")

    if problems:
        return [
            _check(
                "cookies",
                "Прапорці cookies",
                "fail",
                "Небезпечні cookies: " + "; ".join(problems[:8]),
            )
        ]
    return [
        _check(
            "cookies",
            "Прапорці cookies",
            "pass",
            f"Перевірено cookies: {len(cookies)}; Secure, HttpOnly і SameSite присутні.",
        )
    ]


def build_header_checks(security: dict[str, Any] | None) -> list[AuditCheck]:
    if not security:
        return [
            _check(
                f"header_{check_id}",
                title,
                "unknown",
                "Немає даних URLScan для перевірки заголовка.",
            )
            for check_id, _, title in _HEADER_SPECS
        ] + [
            _check(
                "cookies",
                "Прапорці cookies",
                "unknown",
                "Немає даних URLScan для перевірки cookies.",
            ),
            _check(
                "server_banner",
                "Розкриття сервера",
                "unknown",
                "Немає даних URLScan для перевірки Server/X-Powered-By.",
            ),
            _check(
                "cors",
                "CORS-політика",
                "unknown",
                "Немає даних URLScan для перевірки CORS.",
            ),
        ]

    headers = _header_map(security)
    checks: list[AuditCheck] = []

    hsts = headers.get("strict-transport-security")
    if not hsts:
        checks.append(
            _check("hsts", "HSTS", "fail", "Заголовок Strict-Transport-Security відсутній.")
        )
    else:
        max_age = 0
        for part in hsts.split(";"):
            part = part.strip().lower()
            if part.startswith("max-age="):
                try:
                    max_age = int(part.split("=", 1)[1])
                except ValueError:
                    max_age = 0
        if max_age and max_age < 15_552_000:
            checks.append(
                _check(
                    "hsts",
                    "HSTS",
                    "warn",
                    f"HSTS є, але max-age={max_age} менший за рекомендовані 180 днів.",
                )
            )
        else:
            checks.append(_check("hsts", "HSTS", "pass", f"HSTS увімкнено: {hsts}."))

    csp = headers.get("content-security-policy")
    if not csp:
        checks.append(_check("csp", "Content-Security-Policy", "fail", "CSP-заголовок відсутній."))
    elif "unsafe-inline" in csp or "unsafe-eval" in csp:
        checks.append(
            _check(
                "csp",
                "Content-Security-Policy",
                "warn",
                "CSP є, але містить unsafe-inline або unsafe-eval.",
            )
        )
    else:
        checks.append(_check("csp", "Content-Security-Policy", "pass", "CSP присутній."))

    frame_options = headers.get("x-frame-options")
    if "frame-ancestors" in csp.lower() if csp else False:
        checks.append(
            _check(
                "frame_options",
                "X-Frame-Options / frame-ancestors",
                "pass",
                "Захист від вбудовування задано через CSP frame-ancestors.",
            )
        )
    elif frame_options and frame_options.upper() in {"DENY", "SAMEORIGIN"}:
        checks.append(
            _check(
                "frame_options",
                "X-Frame-Options",
                "pass",
                f"X-Frame-Options: {frame_options}.",
            )
        )
    else:
        checks.append(
            _check(
                "frame_options",
                "X-Frame-Options / frame-ancestors",
                "fail",
                "Немає X-Frame-Options і CSP frame-ancestors.",
            )
        )

    content_type_options = headers.get("x-content-type-options", "")
    checks.append(
        _check(
            "content_type_options",
            "X-Content-Type-Options",
            "pass" if content_type_options.lower() == "nosniff" else "fail",
            "MIME-sniffing вимкнено."
            if content_type_options.lower() == "nosniff"
            else "Заголовок X-Content-Type-Options: nosniff відсутній.",
        )
    )

    referrer = headers.get("referrer-policy")
    if not referrer:
        checks.append(
            _check("referrer_policy", "Referrer-Policy", "warn", "Referrer-Policy відсутній.")
        )
    elif referrer.lower() in {"unsafe-url", "no-referrer-when-downgrade"}:
        checks.append(
            _check(
                "referrer_policy",
                "Referrer-Policy",
                "warn",
                f"Referrer-Policy={referrer} передає зайві дані.",
            )
        )
    else:
        checks.append(
            _check("referrer_policy", "Referrer-Policy", "pass", f"Referrer-Policy: {referrer}.")
        )

    permissions = headers.get("permissions-policy")
    checks.append(
        _check(
            "permissions_policy",
            "Permissions-Policy",
            "pass" if permissions else "warn",
            "Permissions-Policy присутній."
            if permissions
            else "Permissions-Policy відсутній; браузерні API не обмежені.",
        )
    )

    checks.extend(_cookie_checks(security))

    server = headers.get("server")
    powered = headers.get("x-powered-by")
    if server or powered:
        checks.append(
            _check(
                "server_banner",
                "Розкриття сервера",
                "warn",
                "Сервер розкриває технології: "
                + ", ".join(
                    filter(
                        None, [server and f"Server={server}", powered and f"X-Powered-By={powered}"]
                    )
                )
                + ".",
            )
        )
    else:
        checks.append(
            _check(
                "server_banner",
                "Розкриття сервера",
                "pass",
                "Server/X-Powered-By не розкривають версії.",
            )
        )

    allow_origin = headers.get("access-control-allow-origin")
    allow_credentials = headers.get("access-control-allow-credentials", "").lower() == "true"
    if allow_origin == "*" and allow_credentials:
        checks.append(
            _check(
                "cors",
                "CORS-політика",
                "fail",
                "Access-Control-Allow-Origin: * разом із credentials — небезпечна комбінація.",
            )
        )
    elif allow_origin == "*":
        checks.append(
            _check(
                "cors",
                "CORS-політика",
                "warn",
                "Access-Control-Allow-Origin: * дозволяє читати відповіді з будь-якого origin.",
            )
        )
    elif allow_origin:
        checks.append(
            _check("cors", "CORS-політика", "pass", f"Дозволений origin: {allow_origin}.")
        )
    else:
        checks.append(_check("cors", "CORS-політика", "pass", "Заголовків CORS не знайдено."))
    return checks
