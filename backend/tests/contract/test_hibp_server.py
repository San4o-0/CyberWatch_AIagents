from __future__ import annotations

import httpx
import pytest
import respx

from mcp_servers.hibp import server


@pytest.fixture(autouse=True)
def _no_rate_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server.RATE_LIMITER, "min_interval_s", 0)
    monkeypatch.setenv("HIBP_API_KEY", "test-key")
    monkeypatch.delenv("MCP_ENV_FILE", raising=False)


async def test_breaches_are_returned_without_email() -> None:
    with respx.mock:
        route = respx.get(url__regex=r"https://haveibeenpwned\.com/api/v3/breachedaccount/.+").mock(
            return_value=httpx.Response(
                200,
                json=[
                    {
                        "Name": "Adobe",
                        "Title": "Adobe",
                        "Domain": "adobe.com",
                        "BreachDate": "2013-10-04",
                        "AddedDate": "2013-12-04T00:00:00Z",
                        "PwnCount": 152445165,
                        "DataClasses": ["Email addresses", "Password hints"],
                        "IsVerified": True,
                        "IsSensitive": False,
                        "IsSpamList": False,
                        "Description": "long html",
                    }
                ],
            )
        )
        result = await server.hibp_breaches("test@example.com")
    assert route.called
    assert result["found"] is True
    assert result["count"] == 1
    assert result["breaches"][0]["name"] == "Adobe"
    assert "test@example.com" not in str(result)


async def test_no_breaches() -> None:
    with respx.mock:
        respx.get(url__regex=r"https://haveibeenpwned\.com/api/v3/breachedaccount/.+").mock(
            return_value=httpx.Response(404)
        )
        result = await server.hibp_breaches("test@example.com")
    assert result == {"found": False, "count": 0, "breaches": []}


async def test_rate_limited() -> None:
    with respx.mock:
        respx.get(url__regex=r"https://haveibeenpwned\.com/api/v3/breachedaccount/.+").mock(
            return_value=httpx.Response(429, headers={"Retry-After": "6"})
        )
        result = await server.hibp_breaches("test@example.com")
    assert result["error"]["code"] == "rate_limited"
    assert result["error"]["retry_after"] == 6


async def test_invalid_email() -> None:
    result = await server.hibp_breaches("not-an-email")
    assert result["error"]["code"] == "invalid_input"


async def test_missing_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("HIBP_API_KEY", raising=False)
    result = await server.hibp_breaches("test@example.com")
    assert result["error"]["code"] == "unavailable"
