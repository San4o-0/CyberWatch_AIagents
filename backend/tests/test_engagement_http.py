from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import httpx
import pytest

from app.engagement.ledger import AuditLedger, BudgetExceeded, RequestBudget
from app.engagement.posture import posture_checks
from app.engagement.scope import PUBLIC_IP, Scope, ScopeError
from app.engagement.tools import GuardedHttp, HttpError

Handler = Callable[[httpx.Request], httpx.Response]


def build(
    tmp_path: Path,
    handler: Handler,
    *,
    targets: list[str] | None = None,
    max_requests: int = 1000,
    max_body_bytes: int = 64000,
    max_redirects: int = 5,
) -> tuple[GuardedHttp, AuditLedger]:
    ledger = AuditLedger(tmp_path / "ledger.jsonl")
    budget = RequestBudget(max_requests, 1000)
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    http = GuardedHttp(
        Scope(targets or [PUBLIC_IP]),
        budget,
        ledger,
        client=client,
        max_body_bytes=max_body_bytes,
        max_redirects=max_redirects,
    )
    return http, ledger


async def test_get_returns_body_headers_and_cookies(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={
                "X-Test": "1",
                "Set-Cookie": "sid=abc; Secure; HttpOnly; SameSite=Lax",
                "Content-Security-Policy": "default-src 'self'",
            },
            content=b"hello",
        )

    http, ledger = build(tmp_path, handler)
    result = await http.get(f"https://{PUBLIC_IP}/")
    assert result.status == 200
    assert result.body == b"hello"
    assert result.headers["x-test"] == "1"
    assert result.set_cookies == ["sid=abc; Secure; HttpOnly; SameSite=Lax"]
    assert result.truncated is False
    assert result.hops == [f"https://{PUBLIC_IP}/"]
    assert ledger.verify() == 1


async def test_out_of_scope_request_never_leaves_the_host(tmp_path: Path) -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(200)

    http, ledger = build(tmp_path, handler)
    with pytest.raises(ScopeError, match="outside the engagement scope"):
        await http.get("https://example.com/")
    assert calls == []
    assert ledger.entries()[0]["event"] == "scope.denied"


async def test_redirect_out_of_scope_is_blocked(tmp_path: Path) -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(302, headers={"Location": "https://evil.example/steal"})

    http, ledger = build(tmp_path, handler)
    with pytest.raises(ScopeError, match="outside the engagement scope"):
        await http.get(f"https://{PUBLIC_IP}/")
    assert len(calls) == 1
    assert ledger.entries()[-1]["event"] == "redirect.blocked"
    assert ledger.verify() >= 2


async def test_in_scope_redirect_is_followed(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/":
            return httpx.Response(302, headers={"Location": "/next"})
        return httpx.Response(200, content=b"done")

    http, ledger = build(tmp_path, handler)
    result = await http.get(f"https://{PUBLIC_IP}/")
    assert result.status == 200
    assert result.url == f"https://{PUBLIC_IP}/next"
    assert len(result.hops) == 2
    assert ledger.verify() == 2


async def test_budget_is_a_hard_stop(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200)

    http, ledger = build(tmp_path, handler, max_requests=1)
    await http.get(f"https://{PUBLIC_IP}/")
    with pytest.raises(BudgetExceeded):
        await http.get(f"https://{PUBLIC_IP}/")
    assert "budget.exhausted" in [entry["event"] for entry in ledger.entries()]


async def test_body_is_truncated(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"0123456789")

    http, _ = build(tmp_path, handler, max_body_bytes=4)
    result = await http.get(f"https://{PUBLIC_IP}/")
    assert result.body == b"0123"
    assert result.truncated is True


async def test_too_many_redirects_is_an_error(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "/loop"})

    http, ledger = build(tmp_path, handler, max_redirects=2)
    with pytest.raises(HttpError, match="too many redirects"):
        await http.get(f"https://{PUBLIC_IP}/")
    assert ledger.verify() > 0


async def test_posture_checks_are_labelled_for_the_engagement(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Set-Cookie": "sid=abc; Secure; HttpOnly; SameSite=Strict"},
        )

    http, _ = build(tmp_path, handler)
    result = await http.get(f"https://{PUBLIC_IP}/")
    checks = posture_checks(result)
    assert all(check.source == "engagement" for check in checks)
    by_id = {check.id: check for check in checks}
    assert by_id["hsts"].status == "fail"
    assert by_id["csp"].status == "fail"
    assert by_id["cookies"].status == "pass"
