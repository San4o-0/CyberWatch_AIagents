from __future__ import annotations

import httpx
import pytest
import respx

from mcp_servers.urlscan import server


@pytest.fixture(autouse=True)
def _no_rate_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server.RATE_LIMITER, "min_interval_s", 0)
    monkeypatch.setenv("URLSCAN_API_KEY", "test-key")
    monkeypatch.delenv("MCP_ENV_FILE", raising=False)


async def test_search_domain() -> None:
    with respx.mock:
        route = respx.get("https://urlscan.io/api/v1/search/").mock(
            return_value=httpx.Response(
                200,
                json={
                    "total": 1,
                    "results": [
                        {
                            "_id": "11111111-1111-1111-1111-111111111111",
                            "task": {
                                "url": "https://example.com",
                                "time": "2026-01-01T00:00:00Z",
                                "screenshotURL": "https://urlscan.io/screenshots/1.png",
                            },
                            "page": {"url": "https://example.com", "domain": "example.com"},
                            "verdicts": {"overall": {"malicious": True, "score": 80}},
                            "result": "https://urlscan.io/result/1/",
                        }
                    ],
                },
            )
        )
        result = await server.urlscan_search("example.com")
    assert route.called
    assert result["found"] is True
    assert result["results"][0]["malicious"] is True
    assert result["results"][0]["screenshot"].endswith("1.png")


async def test_search_url() -> None:
    with respx.mock:
        route = respx.get("https://urlscan.io/api/v1/search/").mock(
            return_value=httpx.Response(200, json={"total": 0, "results": []})
        )
        result = await server.urlscan_search("https://example.com/login")
    assert route.called
    assert result["found"] is False
    assert result["results"] == []


async def test_submit() -> None:
    with respx.mock:
        route = respx.post("https://urlscan.io/api/v1/scan/").mock(
            return_value=httpx.Response(
                200,
                json={
                    "uuid": "11111111-1111-1111-1111-111111111111",
                    "result": "https://urlscan.io/result/1/",
                    "message": "Submission successful",
                },
            )
        )
        result = await server.urlscan_submit("https://example.com")
    assert route.called
    assert result["submitted"] is True
    assert result["visibility"] == "unlisted"
    assert result["uuid"].startswith("1111")


async def test_result_ready_with_redirect() -> None:
    with respx.mock:
        respx.get("https://urlscan.io/api/v1/result/11111111-1111-1111-1111-111111111111/").mock(
            return_value=httpx.Response(
                200,
                json={
                    "task": {
                        "url": "https://example.com",
                        "screenshotURL": "https://urlscan.io/screenshots/1.png",
                    },
                    "page": {"url": "https://evil.example/login", "domain": "evil.example"},
                    "verdicts": {"overall": {"malicious": True, "score": 90}},
                    "lists": {"domains": ["evil.example"], "ips": ["1.2.3.4"], "urls": []},
                    "data": {
                        "requests": [{"response": {"redirectURL": "https://evil.example/login"}}]
                    },
                },
            )
        )
        result = await server.urlscan_result("11111111-1111-1111-1111-111111111111")
    assert result["ready"] is True
    assert result["malicious"] is True
    assert result["redirected_to_other_domain"] is True
    assert result["redirects"] == ["https://evil.example/login"]
    assert result["screenshot"].endswith("1.png")


async def test_result_security_headers() -> None:
    with respx.mock:
        respx.get("https://urlscan.io/api/v1/result/11111111-1111-1111-1111-111111111111/").mock(
            return_value=httpx.Response(
                200,
                json={
                    "task": {"url": "https://example.com"},
                    "page": {
                        "url": "https://example.com",
                        "domain": "example.com",
                        "asn": "AS15133",
                        "asnname": "Edgecast Inc.",
                        "country": "US",
                        "ip": "93.184.216.34",
                    },
                    "verdicts": {"overall": {"malicious": False}},
                    "lists": {"domains": ["example.com"], "ips": [], "urls": []},
                    "data": {
                        "requests": [
                            {
                                "request": {"request": {"url": "https://example.com/"}},
                                "response": {
                                    "response": {
                                        "status": 200,
                                        "headers": {
                                            "Strict-Transport-Security": "max-age=31536000",
                                            "Content-Security-Policy": "default-src 'self'",
                                            "X-Frame-Options": "DENY",
                                            "Set-Cookie": (
                                                "session=abc; Secure; HttpOnly; SameSite=Lax"
                                            ),
                                        },
                                    }
                                },
                            }
                        ]
                    },
                },
            )
        )
        result = await server.urlscan_result("11111111-1111-1111-1111-111111111111")
    security = result["security"]
    assert security["status_code"] == 200
    assert security["headers"]["strict-transport-security"] == "max-age=31536000"
    assert security["headers"]["x-frame-options"] == "DENY"
    assert security["cookies"] == ["session=abc; Secure; HttpOnly; SameSite=Lax"]
    assert result["page_info"]["asn"] == "AS15133"
    assert result["page_info"]["country"] == "US"


async def test_result_pending() -> None:
    with respx.mock:
        respx.get("https://urlscan.io/api/v1/result/11111111-1111-1111-1111-111111111111/").mock(
            return_value=httpx.Response(404)
        )
        result = await server.urlscan_result("11111111-1111-1111-1111-111111111111")
    assert result == {
        "ready": False,
        "uuid": "11111111-1111-1111-1111-111111111111",
    }


async def test_invalid_uuid() -> None:
    result = await server.urlscan_result("not-a-uuid")
    assert result["error"]["code"] == "invalid_input"


async def test_search_without_key_uses_public_api(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("URLSCAN_API_KEY", raising=False)
    with respx.mock:
        route = respx.get("https://urlscan.io/api/v1/search/").mock(
            return_value=httpx.Response(200, json={"total": 0, "results": []})
        )
        result = await server.urlscan_search("example.com")
    assert route.called
    assert "API-Key" not in route.calls.last.request.headers
    assert result["found"] is False


async def test_submit_requires_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("URLSCAN_API_KEY", raising=False)
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post("https://urlscan.io/api/v1/scan/")
        result = await server.urlscan_submit("https://example.com")
    assert not route.called
    assert result["error"]["code"] == "not_configured"


async def test_configured_reports_key_presence(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("URLSCAN_API_KEY", "test-key")
    assert await server.urlscan_configured() == {"configured": True}
    monkeypatch.delenv("URLSCAN_API_KEY")
    assert await server.urlscan_configured() == {"configured": False}


async def test_unauthenticated_403_is_reported_as_missing_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("URLSCAN_API_KEY")
    with respx.mock:
        respx.get(url__startswith="https://urlscan.io/api/v1/search/").mock(
            return_value=httpx.Response(403, json={"message": "API key required"})
        )
        result = await server.urlscan_search("example.com")
    assert result["error"]["code"] == "not_configured"
