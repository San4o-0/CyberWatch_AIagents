from __future__ import annotations

import asyncio
import os
from typing import Any

import dns.asyncresolver
import dns.exception
import dns.resolver
from mcp.server import MCPServer

from mcp_servers.common.errors import ToolError, ToolErrorCode, error_payload
from mcp_servers.common.http import fetch_json
from mcp_servers.common.rate_limit import AsyncRateLimiter
from mcp_servers.common.validation import normalize_domain

mcp = MCPServer("domain-mcp")
RATE_LIMITER = AsyncRateLimiter(float(os.environ.get("DOMAIN_MIN_INTERVAL_S", "1")))
RDAP_BASE_URL = os.environ.get("RDAP_BASE_URL", "https://rdap.org").rstrip("/")


def _vcard_fn(entity: dict[str, Any]) -> str | None:
    vcard = entity.get("vcardArray")
    if not isinstance(vcard, list) or len(vcard) < 2 or not isinstance(vcard[1], list):
        return None
    for item in vcard[1]:
        if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
            value = item[3]
            return str(value) if value else None
    return None


def _registrar(payload: dict[str, Any]) -> str | None:
    entities = payload.get("entities")
    if not isinstance(entities, list):
        return None
    for entity in entities:
        if not isinstance(entity, dict):
            continue
        roles = entity.get("roles")
        if isinstance(roles, list) and "registrar" in roles:
            name = _vcard_fn(entity)
            if name:
                return name
    return None


@mcp.tool()
async def domain_rdap(domain: str) -> dict[str, Any]:
    """Дата реєстрації й реєстратор домену через RDAP."""
    normalized = ""
    try:
        normalized = normalize_domain(domain)
        await RATE_LIMITER.wait()
        payload = await fetch_json("GET", f"{RDAP_BASE_URL}/domain/{normalized}")
    except ToolError as exc:
        if exc.code is ToolErrorCode.NOT_FOUND and normalized:
            return {"found": False, "domain": normalized}
        return error_payload(exc.code, str(exc), retry_after=exc.retry_after)
    except Exception:
        return error_payload(ToolErrorCode.UNAVAILABLE, "RDAP тимчасово недоступний")

    if not isinstance(payload, dict):
        return error_payload(ToolErrorCode.UNAVAILABLE, "RDAP повернув неочікувану відповідь")

    events: dict[str, str] = {}
    raw_events = payload.get("events")
    if isinstance(raw_events, list):
        for event in raw_events:
            if not isinstance(event, dict):
                continue
            action = event.get("eventAction")
            date = event.get("eventDate")
            if isinstance(action, str) and isinstance(date, str):
                events[action] = date

    nameservers: list[str] = []
    raw_nameservers = payload.get("nameservers")
    if isinstance(raw_nameservers, list):
        for server in raw_nameservers:
            if isinstance(server, dict):
                name = server.get("ldhName") or server.get("unicodeName")
                if isinstance(name, str):
                    nameservers.append(name.lower().rstrip("."))

    return {
        "found": True,
        "domain": payload.get("ldhName") or normalized,
        "registrar": _registrar(payload),
        "registered_at": events.get("registration"),
        "expires_at": events.get("expiration"),
        "updated_at": events.get("last changed"),
        "status": payload.get("status") or [],
        "nameservers": nameservers[:10],
    }


async def _resolve_type(
    resolver: dns.asyncresolver.Resolver,
    domain: str,
    record_type: str,
) -> tuple[str, list[Any], str | None]:
    try:
        answer = await resolver.resolve(domain, record_type)
    except dns.resolver.NXDOMAIN:
        return record_type, [], "nxdomain"
    except (dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return record_type, [], None
    except dns.exception.Timeout:
        return record_type, [], "timeout"
    except Exception:
        return record_type, [], "unavailable"
    return record_type, list(answer), None


@mcp.tool()
async def domain_dns(domain: str) -> dict[str, Any]:
    """DNS-записи A, MX, NS."""
    try:
        normalized = normalize_domain(domain)
    except ToolError as exc:
        return error_payload(exc.code, str(exc))

    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = 5.0
    results = await asyncio.gather(
        _resolve_type(resolver, normalized, "A"),
        _resolve_type(resolver, normalized, "MX"),
        _resolve_type(resolver, normalized, "NS"),
    )

    records: dict[str, list[Any]] = {"A": [], "MX": [], "NS": []}
    errors: list[str] = []
    for record_type, answer, error in results:
        if error == "nxdomain":
            return {
                "found": False,
                "domain": normalized,
                "records": records,
                "errors": ["nxdomain"],
            }
        if error:
            errors.append(f"{record_type}:{error}")
            continue
        if record_type == "MX":
            records["MX"] = [
                {
                    "preference": record.preference,
                    "exchange": record.exchange.to_text(omit_final_dot=True).lower().rstrip("."),
                }
                for record in answer
            ]
        elif record_type == "NS":
            records["NS"] = [
                record.to_text(omit_final_dot=True).lower().rstrip(".") for record in answer
            ]
        else:
            records["A"] = [record.to_text() for record in answer]

    return {
        "found": any(records.values()),
        "domain": normalized,
        "records": records,
        "errors": errors,
    }


if __name__ == "__main__":
    mcp.run()
