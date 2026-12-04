from __future__ import annotations

from typing import Any

import httpx
import pytest
import respx

from mcp_servers.domain import server


@pytest.fixture(autouse=True)
def _no_rate_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server.RATE_LIMITER, "min_interval_s", 0)


async def test_rdap_report() -> None:
    with respx.mock:
        respx.get("https://rdap.org/domain/example.com").mock(
            return_value=httpx.Response(
                200,
                json={
                    "ldhName": "EXAMPLE.COM",
                    "status": ["active"],
                    "events": [
                        {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
                        {"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"},
                    ],
                    "entities": [
                        {
                            "roles": ["registrar"],
                            "vcardArray": [
                                "vcard",
                                [
                                    ["version", {}, "text", "4.0"],
                                    ["fn", {}, "text", "Example Registrar"],
                                ],
                            ],
                        }
                    ],
                    "nameservers": [{"ldhName": "A.IANA-SERVERS.NET"}],
                },
            )
        )
        result = await server.domain_rdap("EXAMPLE.com")
    assert result["found"] is True
    assert result["registrar"] == "Example Registrar"
    assert result["registered_at"].startswith("1995-08-14")
    assert result["nameservers"] == ["a.iana-servers.net"]


async def test_rdap_not_found() -> None:
    with respx.mock:
        respx.get("https://rdap.org/domain/example.com").mock(return_value=httpx.Response(404))
        result = await server.domain_rdap("example.com")
    assert result == {"found": False, "domain": "example.com"}


class FakeExchange:
    def to_text(self, *, omit_final_dot: bool = False) -> str:
        return "mail.example.com."


class FakeMX:
    preference = 10
    exchange = FakeExchange()


class FakeTextRecord:
    def __init__(self, value: str) -> None:
        self.value = value

    def to_text(self, *, omit_final_dot: bool = False) -> str:
        return self.value


async def test_dns_records(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_resolve(
        resolver: Any, domain: str, record_type: str
    ) -> tuple[str, list[Any], str | None]:
        if record_type == "A":
            return record_type, [FakeTextRecord("93.184.216.34")], None
        if record_type == "MX":
            return record_type, [FakeMX()], None
        return record_type, [FakeTextRecord("a.iana-servers.net.")], None

    monkeypatch.setattr(server, "_resolve_type", fake_resolve)
    result = await server.domain_dns("example.com")
    assert result["found"] is True
    assert result["records"]["A"] == ["93.184.216.34"]
    assert result["records"]["MX"] == [{"preference": 10, "exchange": "mail.example.com"}]
    assert result["records"]["NS"] == ["a.iana-servers.net"]


async def test_dns_nxdomain(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_resolve(
        resolver: Any, domain: str, record_type: str
    ) -> tuple[str, list[Any], str | None]:
        return record_type, [], "nxdomain"

    monkeypatch.setattr(server, "_resolve_type", fake_resolve)
    result = await server.domain_dns("does-not-exist.invalid")
    assert result["found"] is False
    assert result["errors"] == ["nxdomain"]


async def test_invalid_domain() -> None:
    result = await server.domain_rdap("localhost")
    assert result["error"]["code"] == "invalid_input"


class FakeTxtRecord:
    def __init__(self, value: str) -> None:
        self.strings = [value.encode("utf-8")]

    def to_text(self, *, omit_final_dot: bool = False) -> str:
        return ""


async def test_domain_txt(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_resolve(
        resolver: Any, name: str, record_type: str
    ) -> tuple[str, list[Any], str | None]:
        if name.startswith("_dmarc.") and record_type == "TXT":
            return record_type, [FakeTxtRecord("v=DMARC1; p=reject")], None
        if record_type == "TXT":
            return record_type, [FakeTxtRecord("v=spf1 include:_spf.example.com -all")], None
        if record_type == "MX":
            return record_type, [FakeMX()], None
        if record_type in {"DNSKEY", "DS"}:
            return record_type, [FakeTextRecord("record")], None
        return record_type, [], None

    monkeypatch.setattr(server, "_resolve_type", fake_resolve)
    result = await server.domain_txt("example.com")
    assert result["spf"] == ["v=spf1 include:_spf.example.com -all"]
    assert result["dmarc"] == ["v=DMARC1; p=reject"]
    assert result["mx"] == ["10 mail.example.com"]
    assert result["dnssec"] is True
