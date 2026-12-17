from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

# A stable public unicast address used by tests and by the CLI demo.
PUBLIC_IP = "93.184.216.34"

_ALLOWED_SCHEMES = {"http", "https"}
_BLOCKED_SUFFIXES = (
    ".local",
    ".localhost",
    ".internal",
    ".home",
    ".corp",
    ".lan",
    ".intranet",
    ".private",
)
_METADATA_HOSTS = {
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
    "169.254.169.254",
}
_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class ScopeError(Exception):
    """The URL (or a scope entry) is not safe or not inside the RoE."""


@dataclass(frozen=True)
class _Entry:
    scheme: str | None
    host: str
    wildcard: bool
    port: int | None
    path: str

    def covers(self, scheme: str, host: str, port: int, path: str) -> bool:
        if self.scheme is not None and self.scheme != scheme:
            return False
        if self.wildcard:
            if host != self.host and not host.endswith("." + self.host):
                return False
        elif host != self.host:
            return False
        if self.port is not None:
            if port != self.port:
                return False
        elif port != (443 if scheme == "https" else 80):
            return False
        return self.path == "/" or path == self.path or path.startswith(self.path + "/")


def _normalize_path(path: str) -> str:
    if not path:
        return "/"
    if not path.startswith("/"):
        path = "/" + path
    if len(path) > 1:
        path = path.rstrip("/")
    return path or "/"


def _validate_public_host(host: str, *, allow_local: bool = False) -> None:
    """Reject unsafe hosts; with allow_local, loopback/private LAN targets are permitted.

    Cloud metadata addresses and link-local ranges stay blocked even when local targets
    are allowed.
    """
    host = host.strip().lower().rstrip(".")
    if not host:
        raise ScopeError("host is empty")
    if host in _METADATA_HOSTS:
        raise ScopeError("non-public host")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        unsafe = (
            address.is_link_local
            or address.is_multicast
            or address.is_reserved
            or address.is_unspecified
            or (not address.is_global and not address.is_private and not address.is_loopback)
        )
        if allow_local:
            if unsafe:
                raise ScopeError("non-public host")
            return
        if unsafe or address.is_private or address.is_loopback or not address.is_global:
            raise ScopeError("non-public host")
        return

    local_name = (
        host == "localhost"
        or host.endswith(".localhost")
        or "." not in host
        or host.endswith(_BLOCKED_SUFFIXES)
    )
    if local_name and not allow_local:
        raise ScopeError("non-public host")
    if not allow_local and "." not in host:
        raise ScopeError("non-public host")
    labels = host.split(".")
    min_labels = 1 if allow_local else 2
    if len(labels) < min_labels or any(not _LABEL.match(label) for label in labels):
        raise ScopeError("invalid host")
    if len(host) > 253:
        raise ScopeError("invalid host")


def _parse_entry(raw: str, *, allow_local: bool = False) -> _Entry:
    text = raw.strip()
    if not text:
        raise ScopeError("scope entry is empty")
    if any(char.isspace() for char in text):
        raise ScopeError("scope entry contains whitespace")

    if "://" in text:
        parts = urlsplit(text)
        scheme = parts.scheme.lower()
        if scheme not in _ALLOWED_SCHEMES:
            raise ScopeError("only http and https are allowed in scope entries")
        if parts.username or parts.password:
            raise ScopeError("scope entries cannot contain credentials")
        if parts.query or parts.fragment:
            raise ScopeError("scope entries cannot contain a query or fragment")
        host = (parts.hostname or "").lower().rstrip(".")
        try:
            port = parts.port
        except ValueError as exc:
            raise ScopeError("invalid port in scope entry") from exc
        path = _normalize_path(parts.path)
    else:
        parts = urlsplit("//" + text)
        scheme = None
        if parts.username or parts.password:
            raise ScopeError("scope entries cannot contain credentials")
        if parts.query or parts.fragment:
            raise ScopeError("scope entries cannot contain a query or fragment")
        host = (parts.hostname or "").lower().rstrip(".")
        try:
            port = parts.port
        except ValueError as exc:
            raise ScopeError("invalid port in scope entry") from exc
        path = _normalize_path(parts.path)

    wildcard = host.startswith("*.")
    base = host[2:] if wildcard else host
    if "*" in base:
        raise ScopeError("only a leading '*.' wildcard is allowed")
    _validate_public_host(base, allow_local=allow_local)
    return _Entry(scheme=scheme, host=base, wildcard=wildcard, port=port, path=path)


class Scope:
    """Allowlist + denylist with host, port, scheme and path matching."""

    def __init__(
        self,
        targets: list[str],
        exclude: list[str] | None = None,
        *,
        allow_local: bool = False,
    ) -> None:
        if not targets:
            raise ScopeError("scope needs at least one target")
        self.allow_local = allow_local
        self.targets = tuple(_parse_entry(item, allow_local=allow_local) for item in targets)
        self.excluded = tuple(
            _parse_entry(item, allow_local=allow_local) for item in (exclude or [])
        )

    def check(self, url: str) -> str:
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        if scheme not in _ALLOWED_SCHEMES:
            raise ScopeError("only http and https are allowed")
        if parts.username or parts.password:
            raise ScopeError("URLs with credentials are not allowed")
        host = (parts.hostname or "").lower().rstrip(".")
        if not host:
            raise ScopeError("URL has no host")
        try:
            port = parts.port
        except ValueError as exc:
            raise ScopeError("invalid port in URL") from exc
        if port is None:
            port = 443 if scheme == "https" else 80
        _validate_public_host(host, allow_local=self.allow_local)
        path = _normalize_path(parts.path)

        if not any(entry.covers(scheme, host, port, path) for entry in self.targets):
            raise ScopeError("outside the engagement scope")
        if any(entry.covers(scheme, host, port, path) for entry in self.excluded):
            raise ScopeError("target is excluded by the rules of engagement")
        return url

    def allows(self, url: str) -> bool:
        try:
            self.check(url)
        except ScopeError, ValueError:
            return False
        return True
