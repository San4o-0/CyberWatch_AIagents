from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from app.analysis.domains import (
    decode_idna,
    encode_idna,
    is_ip_literal,
    registrable_domain,
    strip_host,
)

MAX_URL_LENGTH = 4096

_DEFANG_PATTERNS = (
    (re.compile(r"hxxps", re.IGNORECASE), "https"),
    (re.compile(r"hxxp", re.IGNORECASE), "http"),
    (re.compile(r"\[://\]", re.IGNORECASE), "://"),
    (re.compile(r"\[:\]", re.IGNORECASE), ":"),
    (re.compile(r"\[\.\]"), "."),
    (re.compile(r"\(\.\)"), "."),
    (re.compile(r"\{\.\}"), "."),
    (re.compile(r"\[dot\]", re.IGNORECASE), "."),
    (re.compile(r"\(dot\)", re.IGNORECASE), "."),
    (re.compile(r"\{dot\}", re.IGNORECASE), "."),
)
_UNICODE_DOTS = str.maketrans({"。": ".", "．": ".", "｡": "."})
_ZERO_WIDTH = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")


class InvalidUrlError(ValueError):
    pass


@dataclass(frozen=True)
class NormalizedUrl:
    url: str
    scheme: str
    host: str
    host_unicode: str
    was_defanged: bool
    scheme_was_added: bool = False
    port: int | None = None
    registrable_domain: str = ""


def _clean_input(raw: str) -> str:
    value = unicodedata.normalize("NFKC", raw).strip()
    value = _ZERO_WIDTH.sub("", value)
    value = value.translate(_UNICODE_DOTS)
    return "".join(char for char in value if char == "\t" or ord(char) >= 32)


def _refang(value: str) -> tuple[str, bool]:
    result = value
    for pattern, replacement in _DEFANG_PATTERNS:
        result = pattern.sub(replacement, result)
    return result, result != value


def normalize_url(raw: str) -> NormalizedUrl:
    if not isinstance(raw, str):
        raise InvalidUrlError("URL must be a string")

    value = _clean_input(raw)
    if not value:
        raise InvalidUrlError("empty URL")
    if len(value) > MAX_URL_LENGTH:
        raise InvalidUrlError("URL is too long")

    value, was_defanged = _refang(value)
    if any(char.isspace() for char in value):
        raise InvalidUrlError("URL contains whitespace")

    scheme_was_added = False
    if "://" not in value:
        value = f"https:{value}" if value.startswith("//") else f"https://{value}"
        scheme_was_added = True

    try:
        parts = urlsplit(value)
    except ValueError as exc:
        raise InvalidUrlError("malformed URL") from exc

    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        raise InvalidUrlError("only http and https URLs are supported")
    if parts.username is not None or parts.password is not None:
        raise InvalidUrlError("URLs with credentials are not supported")

    raw_host = strip_host(parts.hostname or "")
    if not raw_host:
        raise InvalidUrlError("URL has no host")
    if "%" in raw_host:
        raise InvalidUrlError("URL host has an unsupported zone identifier")

    if is_ip_literal(raw_host):
        host = raw_host
        host_unicode = raw_host
        netloc_host = f"[{host}]" if ":" in host else host
    else:
        try:
            host = encode_idna(raw_host)
        except ValueError as exc:
            raise InvalidUrlError(str(exc)) from exc
        host_unicode = decode_idna(host)
        netloc_host = host
        if len(host) > 253:
            raise InvalidUrlError("host is too long")

    try:
        port = parts.port
    except ValueError as exc:
        raise InvalidUrlError("invalid port") from exc
    if port is not None and not 1 <= port <= 65535:
        raise InvalidUrlError("invalid port")

    netloc = netloc_host if port is None else f"{netloc_host}:{port}"
    normalized = urlunsplit((scheme, netloc, parts.path, parts.query, parts.fragment))
    if len(normalized) > MAX_URL_LENGTH:
        raise InvalidUrlError("URL is too long")

    return NormalizedUrl(
        url=normalized,
        scheme=scheme,
        host=host,
        host_unicode=host_unicode,
        was_defanged=was_defanged,
        scheme_was_added=scheme_was_added,
        port=port,
        registrable_domain=registrable_domain(host),
    )
