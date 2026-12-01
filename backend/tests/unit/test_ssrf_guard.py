import ipaddress

import pytest

from app.analysis.domains import parse_ip_literal
from app.analysis.ssrf_guard import (
    ALLOWED_SCHEMES,
    forbidden_addresses,
    host_is_public,
    is_forbidden_hostname,
    is_forbidden_target,
)


def test_allowed_schemes() -> None:
    assert frozenset({"http", "https"}) == ALLOWED_SCHEMES


@pytest.mark.parametrize(
    "host",
    [
        "127.0.0.1",
        "127.1",
        "2130706433",
        "0x7f000001",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "0.0.0.0",
        "100.64.0.1",
        "192.0.2.1",
        "198.18.0.1",
        "::1",
        "fc00::1",
        "fe80::1",
        "2001:db8::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
    ],
)
def test_forbidden_addresses(host: str) -> None:
    assert is_forbidden_target("https", host) is True


@pytest.mark.parametrize("host", ["8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700:4700::1111"])
def test_public_addresses(host: str) -> None:
    assert is_forbidden_target("https", host) is False


@pytest.mark.parametrize(
    "host",
    ["localhost", "foo.local", "x.internal", "metadata.google.internal"],
)
def test_forbidden_hostnames(host: str) -> None:
    assert is_forbidden_hostname(host) is True


def test_public_hostname_is_not_forbidden_sync() -> None:
    assert is_forbidden_target("https", "example.com") is False


def test_scheme_is_checked() -> None:
    assert is_forbidden_target("ftp", "example.com") is True
    assert is_forbidden_target("file", "example.com") is True


@pytest.mark.asyncio
async def test_host_is_public_for_ip_literals() -> None:
    assert await host_is_public("127.0.0.1") is False
    assert await host_is_public("8.8.8.8") is True
    assert await host_is_public("localhost") is False


def test_parse_ip_literal_forms() -> None:
    assert parse_ip_literal("127.1") == ipaddress.ip_address("127.0.0.1")
    assert parse_ip_literal("0x7f000001") == ipaddress.ip_address("127.0.0.1")
    assert parse_ip_literal("2130706433") == ipaddress.ip_address("127.0.0.1")
    assert parse_ip_literal("example.com") is None


def test_forbidden_addresses_list() -> None:
    result = forbidden_addresses(
        [ipaddress.ip_address("127.0.0.1"), ipaddress.ip_address("8.8.8.8")]
    )
    assert result == ["127.0.0.1"]
