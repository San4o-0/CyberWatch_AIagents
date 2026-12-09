from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

from email_validator import EmailNotValidError, validate_email

from mcp_servers.common.errors import ToolError, ToolErrorCode

MAX_URL_LENGTH = 4096
MAX_DOMAIN_LENGTH = 253
MAX_USERNAME_LENGTH = 64
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$")
_PRIVATE_HOSTS = frozenset({"localhost", "localhost.localdomain"})


def _fail(message: str) -> ToolError:
    return ToolError(ToolErrorCode.INVALID_INPUT, message)


def _is_private_ip(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    )


def normalize_domain(value: str) -> str:
    domain = value.strip().strip("[]").lower().rstrip(".")
    if not domain or len(domain) > MAX_DOMAIN_LENGTH:
        raise _fail("Некоректний домен")
    if any(char in domain for char in "/@: \t\r\n"):
        raise _fail("Некоректний домен")
    if any(domain.endswith(suffix) for suffix in (".local", ".internal", ".home.arpa", ".lan")):
        raise _fail("Внутрішні домени заборонені")
    try:
        address = ipaddress.ip_address(domain)
    except ValueError:
        address = None
    if address is not None:
        raise _fail("Очікується доменне ім'я, а не IP-адреса")
    try:
        encoded = domain.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise _fail("Некоректний домен") from exc
    labels = encoded.split(".")
    if len(labels) < 2 or any(not _LABEL_RE.match(label) for label in labels):
        raise _fail("Некоректний домен")
    if len(labels[-1]) < 2:
        raise _fail("Некоректний домен")
    return encoded


def normalize_url(value: str) -> str:
    raw = value.strip()
    if not raw or len(raw) > MAX_URL_LENGTH:
        raise _fail("Некоректний URL")
    if any(char.isspace() for char in raw):
        raise _fail("URL містить пробіли")
    try:
        parts = urlsplit(raw)
    except ValueError as exc:
        raise _fail("Некоректний URL") from exc
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        raise _fail("Дозволені лише http та https")
    if parts.username is not None or parts.password is not None:
        raise _fail("URL з логіном і паролем не підтримуються")
    host = (parts.hostname or "").strip().strip("[]").lower().rstrip(".")
    if not host:
        raise _fail("URL не містить хоста")
    if host in _PRIVATE_HOSTS or _is_private_ip(host):
        raise _fail("Внутрішні адреси заборонені")
    if ":" not in host:
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise _fail("Некоректний хост") from exc
    try:
        port = parts.port
    except ValueError as exc:
        raise _fail("Некоректний порт") from exc
    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc = f"{netloc}:{port}"
    return urlunsplit((scheme, netloc, parts.path, parts.query, ""))


def normalize_email(value: str) -> str:
    try:
        result = validate_email(value.strip(), check_deliverability=False)
    except EmailNotValidError as exc:
        raise _fail("Некоректна адреса пошти") from exc
    if len(result.normalized) > 320:
        raise _fail("Адреса пошти задовга")
    return result.normalized


def normalize_username(value: str) -> str:
    username = value.strip().lstrip("@")
    if not username or len(username) > MAX_USERNAME_LENGTH:
        raise _fail("Некоректний нікнейм")
    if not _USERNAME_RE.match(username):
        raise _fail(
            "Нікнейм може містити лише латинські літери, цифри, крапку, дефіс і підкреслення"
        )
    if username.endswith((".", "-", "_")):
        raise _fail("Некоректний нікнейм")
    return username
