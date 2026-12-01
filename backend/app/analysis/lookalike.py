from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from app.analysis.domains import (
    decode_idna,
    domain_label,
    encode_idna,
    is_ip_literal,
    is_subdomain_of,
    registrable_domain,
    strip_host,
)

MAX_DISTANCE = 2

_HOMOGLYPHS = str.maketrans(
    {
        "а": "a",
        "в": "b",
        "г": "r",
        "е": "e",
        "ё": "e",
        "к": "k",
        "м": "m",
        "н": "h",
        "о": "o",
        "р": "p",
        "с": "c",
        "т": "t",
        "у": "y",
        "х": "x",
        "і": "i",
        "ї": "i",
        "ј": "j",
        "ѕ": "s",
        "ԁ": "d",
        "ӏ": "l",
        "ǀ": "l",
        "ı": "i",
        "α": "a",
        "ο": "o",
        "ρ": "p",
        "ν": "v",
        "ι": "i",
        "κ": "k",
        "τ": "t",
        "υ": "u",
        "χ": "x",
    }
)
_SEPARATORS = re.compile(r"[-_.\s]")
_DIGIT_HOMOGLYPHS = frozenset("0135789")


@dataclass(frozen=True)
class Brand:
    name: str
    domain: str
    aliases: tuple[str, ...]
    owned_domains: tuple[str, ...]


@dataclass(frozen=True)
class LookalikeMatch:
    brand: str
    brand_domain: str
    distance: int
    homoglyphs: bool
    punycode: bool
    reason: str


@lru_cache(maxsize=1)
def load_brands() -> tuple[Brand, ...]:
    path = Path(__file__).with_name("brands.json")
    raw: Any = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(raw, list):
        raise ValueError("brands.json must contain a list")
    brands: list[Brand] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name", "")).strip()
        domain = strip_host(str(item.get("domain", "")))
        if not name or not domain:
            continue
        aliases = tuple(str(alias).strip().lower() for alias in item.get("aliases", []) if alias)
        owned = tuple(strip_host(str(value)) for value in item.get("owned_domains", []) if value)
        brands.append(Brand(name=name, domain=domain, aliases=aliases, owned_domains=owned))
    return tuple(brands)


def _compact(value: str) -> str:
    return _SEPARATORS.sub("", value.translate(_HOMOGLYPHS).lower())


def _has_homoglyphs(value: str) -> bool:
    if any(ord(char) in _HOMOGLYPHS for char in value):
        return True
    return any(char in _DIGIT_HOMOGLYPHS for char in value)


def _levenshtein(left: str, right: str, limit: int) -> int:
    if abs(len(left) - len(right)) > limit:
        return limit + 1
    if left == right:
        return 0
    previous = list(range(len(right) + 1))
    for i, left_char in enumerate(left, start=1):
        current = [i]
        best = current[0]
        for j, right_char in enumerate(right, start=1):
            cost = 0 if left_char == right_char else 1
            value = min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost)
            current.append(value)
            best = min(best, value)
        if best > limit:
            return limit + 1
        previous = current
    return previous[-1]


def _subdomain_labels(host_unicode: str, registrable_unicode: str) -> tuple[str, ...]:
    host_labels = host_unicode.split(".")
    registrable_labels = registrable_unicode.split(".")
    if len(host_labels) <= len(registrable_labels):
        return ()
    return tuple(host_labels[: -len(registrable_labels)])


def lookalike_check(domain: str) -> LookalikeMatch | None:
    raw_host = strip_host(domain)
    if not raw_host or is_ip_literal(raw_host):
        return None
    try:
        host = encode_idna(raw_host)
    except ValueError:
        host = raw_host
    if "." not in host:
        return None

    registrable = registrable_domain(host)
    registrable_unicode = decode_idna(registrable)
    host_unicode = decode_idna(host)
    sld_unicode = domain_label(registrable_unicode)
    sld = _compact(sld_unicode)
    sub_labels = _subdomain_labels(host_unicode, registrable_unicode)
    punycode = any(label.startswith("xn--") for label in host.split("."))

    for brand in load_brands():
        owned = (brand.domain, *brand.owned_domains)
        if any(is_subdomain_of(registrable, candidate) for candidate in owned):
            continue

        brand_tokens = (domain_label(brand.domain), *brand.aliases)
        normalized_tokens = {_compact(token) for token in brand_tokens if token}
        normalized_tokens.discard("")

        for token in normalized_tokens:
            distance = _levenshtein(sld, token, MAX_DISTANCE)
            if distance <= MAX_DISTANCE and (len(token) > 5 or distance == 0):
                homoglyphs = _has_homoglyphs(sld_unicode) or punycode
                reason = "punycode" if punycode else ("homoglyph" if homoglyphs else "distance")
                return LookalikeMatch(
                    brand=brand.name,
                    brand_domain=brand.domain,
                    distance=distance,
                    homoglyphs=homoglyphs,
                    punycode=punycode,
                    reason=reason,
                )

        for label in sub_labels:
            if _compact(label) in normalized_tokens:
                return LookalikeMatch(
                    brand=brand.name,
                    brand_domain=brand.domain,
                    distance=0,
                    homoglyphs=_has_homoglyphs(label) or punycode,
                    punycode=punycode,
                    reason="punycode" if punycode else "subdomain",
                )

    return None
