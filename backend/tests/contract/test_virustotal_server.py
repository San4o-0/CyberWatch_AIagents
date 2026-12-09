from __future__ import annotations

import re

import httpx
import pytest
import respx

from mcp_servers.virustotal import server


@pytest.fixture(autouse=True)
def _no_rate_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server.RATE_LIMITER, "min_interval_s", 0)


@pytest.fixture(autouse=True)
def _api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test-key")
    monkeypatch.delenv("MCP_ENV_FILE", raising=False)


async def test_url_report() -> None:
    with respx.mock:
        route = respx.get(url__regex=r"https://www\.virustotal\.com/api/v3/urls/.+").mock(
            return_value=httpx.Response(
                200,
                json={
                    "data": {
                        "attributes": {
                            "last_analysis_stats": {
                                "malicious": 3,
                                "suspicious": 1,
                                "harmless": 60,
                                "undetected": 4,
                            },
                            "categories": {"engine": "phishing"},
                            "last_analysis_date": 1700000000,
                            "reputation": -10,
                            "times_submitted": 5,
                        }
                    }
                },
            )
        )
        result = await server.vt_url_report("https://example.com/path")
    assert route.called
    assert result["found"] is True
    assert result["malicious"] == 3
    assert result["suspicious"] == 1
    assert result["categories"] == {"engine": "phishing"}
    assert result["last_analysis_date"].startswith("2023-11-1")


async def test_url_report_not_found() -> None:
    with respx.mock:
        respx.get(url__regex=r"https://www\.virustotal\.com/api/v3/urls/.+").mock(
            return_value=httpx.Response(404)
        )
        result = await server.vt_url_report("https://example.com")
    assert result == {"found": False, "url": "https://example.com"}


async def test_url_report_rate_limited() -> None:
    with respx.mock:
        respx.get(url__regex=r"https://www\.virustotal\.com/api/v3/urls/.+").mock(
            return_value=httpx.Response(429, headers={"Retry-After": "60"})
        )
        result = await server.vt_url_report("https://example.com")
    assert result["error"]["code"] == "rate_limited"
    assert result["error"]["retry_after"] == 60


async def test_missing_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    result = await server.vt_url_report("https://example.com")
    assert result["error"]["code"] == "unavailable"


async def test_domain_report() -> None:
    with respx.mock:
        respx.get("https://www.virustotal.com/api/v3/domains/example.com").mock(
            return_value=httpx.Response(
                200,
                json={
                    "data": {
                        "attributes": {
                            "reputation": 5,
                            "creation_date": 946684800,
                            "registrar": "Example Registrar",
                            "last_analysis_stats": {"malicious": 0, "suspicious": 0},
                            "last_https_certificate": {
                                "validity": {
                                    "not_before": "2026-01-01T00:00:00Z",
                                    "not_after": "2027-01-01T00:00:00Z",
                                },
                                "issuer": {"CN": "Example CA"},
                            },
                        }
                    }
                },
            )
        )
        result = await server.vt_domain_report("EXAMPLE.com")
    assert result["found"] is True
    assert result["domain"] == "example.com"
    assert result["registrar"] == "Example Registrar"
    assert result["last_https_certificate"]["issuer"]["CN"] == "Example CA"


async def test_domain_report_not_found() -> None:
    with respx.mock:
        respx.get("https://www.virustotal.com/api/v3/domains/example.com").mock(
            return_value=httpx.Response(404)
        )
        result = await server.vt_domain_report("example.com")
    assert result == {"found": False, "domain": "example.com"}


async def test_submit_url() -> None:
    with respx.mock:
        route = respx.post("https://www.virustotal.com/api/v3/urls").mock(
            return_value=httpx.Response(
                200,
                json={"data": {"id": "analysis-1", "type": "analysis"}},
            )
        )
        result = await server.vt_submit_url("https://example.com")
    assert route.called
    assert result["submitted"] is True
    assert result["analysis_id"] == "analysis-1"


async def test_invalid_url() -> None:
    result = await server.vt_url_report("ftp://example.com")
    assert result["error"]["code"] == "invalid_input"


def test_url_id_is_base64url() -> None:
    encoded = server._url_id("https://example.com")
    assert re.fullmatch(r"[A-Za-z0-9_-]+", encoded)
    assert "=" not in encoded


SHA = "a" * 64


async def test_file_report_found() -> None:
    with respx.mock:
        respx.get(f"https://www.virustotal.com/api/v3/files/{SHA}").mock(
            return_value=httpx.Response(
                200,
                json={
                    "data": {
                        "attributes": {
                            "last_analysis_stats": {"malicious": 7, "suspicious": 1},
                            "type_description": "Win32 EXE",
                            "popular_threat_classification": {
                                "suggested_threat_label": "trojan.agent/tesla"
                            },
                            "signature_info": {"verified": "Unsigned"},
                        }
                    }
                },
            )
        )
        result = await server.vt_file_report(SHA.upper())
    assert result["found"] is True
    assert result["malicious"] == 7
    assert result["threat_label"] == "trojan.agent/tesla"
    assert result["type_description"] == "Win32 EXE"


async def test_file_report_unknown_file() -> None:
    with respx.mock:
        respx.get(f"https://www.virustotal.com/api/v3/files/{SHA}").mock(
            return_value=httpx.Response(404, json={"error": {"code": "NotFoundError"}})
        )
        result = await server.vt_file_report(SHA)
    assert result == {"found": False, "sha256": SHA}


async def test_file_report_rejects_bad_hash() -> None:
    result = await server.vt_file_report("not-a-hash")
    assert result["error"]["code"] == "invalid_input"
