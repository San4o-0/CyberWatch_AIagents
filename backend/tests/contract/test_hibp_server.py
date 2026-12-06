from __future__ import annotations

import logging

import httpx
import pytest
import respx

from mcp_servers.hibp import server


@pytest.fixture(autouse=True)
def _no_rate_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server.RATE_LIMITER, "min_interval_s", 0)
    monkeypatch.setattr(server.XON_RATE_LIMITER, "min_interval_s", 0)
    monkeypatch.setenv("HIBP_API_KEY", "test-key")
    monkeypatch.setenv("XON_FALLBACK", "false")
    monkeypatch.delenv("BREACH_PROVIDER", raising=False)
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
    assert result["source"] == "HIBP"
    assert "test@example.com" not in str(result)


async def test_no_breaches() -> None:
    with respx.mock:
        respx.get(url__regex=r"https://haveibeenpwned\.com/api/v3/breachedaccount/.+").mock(
            return_value=httpx.Response(404)
        )
        result = await server.hibp_breaches("test@example.com")
    assert result == {"found": False, "count": 0, "breaches": [], "source": "HIBP"}


async def test_rate_limited() -> None:
    with respx.mock:
        respx.get(url__regex=r"https://haveibeenpwned\.com/api/v3/breachedaccount/.+").mock(
            return_value=httpx.Response(429, headers={"Retry-After": "6"})
        )
        result = await server.hibp_breaches("test@example.com")
    assert result["error"]["code"] == "rate_limited"
    assert result["error"]["retry_after"] == 6
    assert result["source"] == "HIBP"


async def test_invalid_email() -> None:
    result = await server.hibp_breaches("not-an-email")
    assert result["error"]["code"] == "invalid_input"


async def test_missing_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("HIBP_API_KEY", raising=False)
    result = await server.hibp_breaches("test@example.com")
    assert result["error"]["code"] == "unavailable"
    assert result["source"] == "HIBP"
    assert "BREACH_PROVIDER=xon" in result["error"]["message"]


async def test_email_is_not_written_to_logs(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO)
    with respx.mock:
        respx.get(url__regex=r"https://haveibeenpwned\.com/api/v3/breachedaccount/.+").mock(
            return_value=httpx.Response(404)
        )
        await server.hibp_breaches("private@example.com")
    assert "private@example.com" not in caplog.text
    assert "private%40example.com" not in caplog.text


async def test_xon_used_without_hibp_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("HIBP_API_KEY", raising=False)
    monkeypatch.setenv("XON_FALLBACK", "true")
    with respx.mock:
        route = respx.get("https://api.xposedornot.com/v1/breach-analytics").mock(
            return_value=httpx.Response(
                200,
                json={
                    "ExposedBreaches": {
                        "breaches_details": [
                            {
                                "breach": "Example",
                                "domain": "example.com",
                                "xposed_date": "2024",
                                "xposed_data": "Email addresses;Passwords",
                                "xposed_records": 1000,
                                "verified": "Yes",
                            }
                        ]
                    }
                },
            )
        )
        result = await server.hibp_breaches("test@example.com")
    assert route.called
    assert result["source"] == "XposedOrNot"
    assert result["found"] is True
    assert result["breaches"][0]["name"] == "Example"
    assert result["breaches"][0]["data_classes"] == ["Email addresses", "Passwords"]
    assert result["breaches"][0]["is_verified"] is True
    assert "test@example.com" not in str(result)


async def test_xon_provider_skips_hibp(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BREACH_PROVIDER", "xon")
    with respx.mock:
        xon_route = respx.get("https://api.xposedornot.com/v1/breach-analytics").mock(
            return_value=httpx.Response(
                200,
                json={
                    "ExposedBreaches": {
                        "breaches_details": [
                            {
                                "breach": "Example",
                                "xposed_date": "2024",
                                "xposed_data": "Email addresses",
                                "verified": "Yes",
                            }
                        ]
                    }
                },
            )
        )
        hibp_route = respx.get(
            url__regex=r"https://haveibeenpwned\.com/api/v3/breachedaccount/.+"
        ).mock(return_value=httpx.Response(500))
        result = await server.hibp_breaches("test@example.com")
    assert xon_route.called
    assert not hibp_route.called
    assert result["source"] == "XposedOrNot"
    assert result["found"] is True


async def test_hibp_provider_does_not_fall_back(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BREACH_PROVIDER", "hibp")
    monkeypatch.setenv("XON_FALLBACK", "true")
    with respx.mock:
        xon_route = respx.get("https://api.xposedornot.com/v1/breach-analytics").mock(
            return_value=httpx.Response(200, json={})
        )
        respx.get(url__regex=r"https://haveibeenpwned\.com/api/v3/breachedaccount/.+").mock(
            return_value=httpx.Response(429, headers={"Retry-After": "6"})
        )
        result = await server.hibp_breaches("test@example.com")
    assert not xon_route.called
    assert result["source"] == "HIBP"
    assert result["error"]["code"] == "rate_limited"


async def test_auto_falls_back_on_invalid_hibp_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BREACH_PROVIDER", "auto")
    monkeypatch.setenv("XON_FALLBACK", "true")
    with respx.mock:
        respx.get(url__regex=r"https://haveibeenpwned\.com/api/v3/breachedaccount/.+").mock(
            return_value=httpx.Response(401)
        )
        xon_route = respx.get("https://api.xposedornot.com/v1/breach-analytics").mock(
            return_value=httpx.Response(
                200,
                json={
                    "ExposedBreaches": {
                        "breaches_details": [
                            {
                                "breach": "Example",
                                "xposed_date": "2024",
                                "xposed_data": "Passwords",
                                "verified": "Yes",
                            }
                        ]
                    }
                },
            )
        )
        result = await server.hibp_breaches("test@example.com")
    assert xon_route.called
    assert result["source"] == "XposedOrNot"
    assert result["found"] is True


async def test_hibp_failure_falls_back_to_xon(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XON_FALLBACK", "true")
    with respx.mock:
        respx.get(url__regex=r"https://haveibeenpwned\.com/api/v3/breachedaccount/.+").mock(
            return_value=httpx.Response(429, headers={"Retry-After": "6"})
        )
        respx.get("https://api.xposedornot.com/v1/breach-analytics").mock(
            return_value=httpx.Response(
                200,
                json={
                    "ExposedBreaches": {
                        "breaches_details": [
                            {
                                "breach": "Example",
                                "xposed_date": "2024",
                                "xposed_data": "Email addresses",
                                "verified": "Yes",
                            }
                        ]
                    }
                },
            )
        )
        result = await server.hibp_breaches("test@example.com")
    assert result["source"] == "XposedOrNot"
    assert result["found"] is True


async def test_many_breaches_are_capped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("HIBP_API_KEY", raising=False)
    monkeypatch.setenv("XON_FALLBACK", "true")
    details = [
        {
            "breach": f"Example {index}",
            "xposed_date": "2024",
            "xposed_data": "Email addresses",
            "verified": "Yes",
        }
        for index in range(55)
    ]
    with respx.mock:
        respx.get("https://api.xposedornot.com/v1/breach-analytics").mock(
            return_value=httpx.Response(
                200,
                json={"ExposedBreaches": {"breaches_details": details}},
            )
        )
        result = await server.hibp_breaches("test@example.com")
    assert result["count"] == 55
    assert len(result["breaches"]) == server.MAX_BREACHES
    assert result["truncated"] is True


async def test_xon_no_breaches(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("HIBP_API_KEY", raising=False)
    monkeypatch.setenv("XON_FALLBACK", "true")
    with respx.mock:
        respx.get("https://api.xposedornot.com/v1/breach-analytics").mock(
            return_value=httpx.Response(
                200,
                json={
                    "BreachMetrics": None,
                    "BreachesSummary": {"site": ""},
                    "ExposedBreaches": None,
                },
            )
        )
        result = await server.hibp_breaches("test@example.com")
    assert result == {
        "found": False,
        "count": 0,
        "breaches": [],
        "source": "XposedOrNot",
    }
