from __future__ import annotations

import asyncio
import ipaddress
from collections.abc import Iterable

import dns.asyncresolver
import dns.exception

from app.analysis.domains import parse_ip_literal, strip_host

ALLOWED_SCHEMES = frozenset({"http", "https"})

FORBIDDEN_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
    ipaddress.ip_network("2001:db8::/32"),
)

FORBIDDEN_HOST_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".intranet",
    ".home.arpa",
    ".lan",
)

FORBIDDEN_HOSTS = frozenset(
    {
        "localhost",
        "metadata.google.internal",
        "metadata",
    }
)


def _embedded_ipv4(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | None:
    if isinstance(address, ipaddress.IPv6Address):
        return address.ipv4_mapped
    return None


def is_forbidden_ip(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    mapped = _embedded_ipv4(address)
    if mapped is not None:
        address = mapped
    if (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    ):
        return True
    return any(
        address in network for network in FORBIDDEN_NETWORKS if network.version == address.version
    )


def is_forbidden_hostname(host: str) -> bool:
    clean = strip_host(host)
    if not clean:
        return True
    if clean in FORBIDDEN_HOSTS:
        return True
    return any(clean.endswith(suffix) for suffix in FORBIDDEN_HOST_SUFFIXES)


def is_forbidden_target(scheme: str, host: str) -> bool:
    if scheme.lower() not in ALLOWED_SCHEMES:
        return True
    if is_forbidden_hostname(host):
        return True
    address = parse_ip_literal(host)
    return address is not None and is_forbidden_ip(address)


def is_local_or_private_host(host: str) -> bool:
    """True for loopback/private LAN targets that an owner may scan locally.

    Cloud metadata hostnames and link-local addresses are never local LAN targets.
    """
    clean = strip_host(host)
    if not clean or clean in {
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
    }:
        return False
    address = parse_ip_literal(clean)
    if address is not None:
        if address.is_link_local or address.is_multicast or address.is_reserved:
            return False
        if address.is_unspecified:
            return False
        return bool(address.is_private or address.is_loopback)
    return bool(
        clean == "localhost"
        or clean.endswith(".localhost")
        or "." not in clean
        or any(clean.endswith(suffix) for suffix in FORBIDDEN_HOST_SUFFIXES)
    )


async def resolve_host_addresses(host: str) -> list[str]:
    clean = strip_host(host)
    if not clean:
        return []
    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = 5.0
    tasks = [resolver.resolve(clean, record_type) for record_type in ("A", "AAAA")]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    addresses: list[str] = []
    for result in results:
        if isinstance(result, BaseException):
            continue
        for answer in result:
            addresses.append(str(answer))
    return addresses


async def host_is_public(host: str) -> bool | None:
    """Return True/False when the host resolves, None when it cannot be resolved."""
    if is_forbidden_hostname(host):
        return False
    literal = parse_ip_literal(host)
    if literal is not None:
        return not is_forbidden_ip(literal)

    addresses = await resolve_host_addresses(host)
    if not addresses:
        return None
    parsed: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for value in addresses:
        try:
            parsed.append(ipaddress.ip_address(value))
        except ValueError:
            continue
    if not parsed:
        return None
    return not any(is_forbidden_ip(address) for address in parsed)


def forbidden_addresses(
    addresses: Iterable[ipaddress.IPv4Address | ipaddress.IPv6Address],
) -> list[str]:
    return [str(address) for address in addresses if is_forbidden_ip(address)]
