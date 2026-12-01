"""Helpers for host names and registrable domains.

The project deliberately avoids a network-backed public suffix list.  We only
need a small, stable set of suffixes for the domains used by the app and for
Ukrainian banks/brands.  Unknown suffixes fall back to the last two labels.
"""

from __future__ import annotations

import contextlib
import ipaddress
import re
import socket

PUBLIC_SUFFIXES = frozenset(
    {
        "com.ua",
        "net.ua",
        "org.ua",
        "edu.ua",
        "gov.ua",
        "in.ua",
        "kiev.ua",
        "lviv.ua",
        "odessa.ua",
        "kharkiv.ua",
        "dn.ua",
        "com.pl",
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "com.au",
        "net.au",
        "org.au",
        "co.nz",
        "co.za",
        "com.br",
        "com.tr",
        "com.cn",
        "co.jp",
        "co.kr",
        "com.mx",
        "com.ar",
        "com.sg",
        "com.hk",
        "com.tw",
    }
)

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_INTEGER_RE = re.compile(r"^\d{1,10}$")
_HEX_RE = re.compile(r"^0x[0-9a-f]{1,8}$", re.IGNORECASE)
_OCTAL_RE = re.compile(r"^0[0-7]{1,11}$")
_DOTTED_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){0,3}$")


def strip_host(host: str) -> str:
    return host.strip().strip("[]").strip().rstrip(".").lower()


def decode_idna(host: str) -> str:
    labels: list[str] = []
    for label in strip_host(host).split("."):
        if label.startswith("xn--"):
            try:
                labels.append(label.encode("ascii").decode("idna"))
            except UnicodeError:
                labels.append(label)
        else:
            labels.append(label)
    return ".".join(labels)


def encode_idna(host: str) -> str:
    host = strip_host(host)
    if not host:
        return ""
    try:
        encoded = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("invalid internationalized host") from exc
    labels = encoded.split(".")
    if any(not label or not _LABEL_RE.match(label) for label in labels):
        raise ValueError("invalid host label")
    return encoded


def is_punycode(host: str) -> bool:
    return any(label.startswith("xn--") for label in strip_host(host).split("."))


def parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse all common IPv4 spellings, including 127.1, 0x7f000001 and 2130706433."""
    clean = strip_host(host)
    if not clean:
        return None
    try:
        return ipaddress.ip_address(clean)
    except ValueError:
        pass

    candidates: list[str] = []
    if _INTEGER_RE.match(clean):
        value = int(clean, 10)
        if 0 <= value <= 0xFFFFFFFF:
            candidates.append(str(ipaddress.IPv4Address(value)))
    elif _HEX_RE.match(clean):
        candidates.append(str(ipaddress.IPv4Address(int(clean, 16))))
    elif _OCTAL_RE.match(clean):
        candidates.append(str(ipaddress.IPv4Address(int(clean, 8))))
    elif _DOTTED_RE.match(clean):
        with contextlib.suppress(OSError):
            candidates.append(socket.inet_ntoa(socket.inet_aton(clean)))

    for candidate in candidates:
        try:
            return ipaddress.ip_address(candidate)
        except ValueError:
            continue
    return None


def is_ip_literal(host: str) -> bool:
    return parse_ip_literal(host) is not None


def registrable_domain(host: str) -> str:
    clean = strip_host(host)
    if not clean or is_ip_literal(clean):
        return clean
    labels = clean.split(".")
    if len(labels) < 2:
        return clean
    suffix = ".".join(labels[-2:])
    if suffix in PUBLIC_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return suffix


def domain_label(host: str) -> str:
    """Return the label immediately to the left of the public suffix."""
    clean = strip_host(host)
    if is_ip_literal(clean):
        return clean
    labels = clean.split(".")
    registrable = registrable_domain(clean)
    registrable_labels = registrable.split(".")
    if len(registrable_labels) >= 3:
        return registrable_labels[0]
    if len(labels) >= 2:
        return labels[-2]
    return clean


def is_subdomain_of(host: str, parent: str) -> bool:
    clean_host = strip_host(host)
    clean_parent = strip_host(parent)
    return clean_host == clean_parent or clean_host.endswith(f".{clean_parent}")
