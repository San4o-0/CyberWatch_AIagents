from __future__ import annotations

import asyncio
import os
import struct
from pathlib import Path
from typing import Any

ENGINE = "ClamAV"
CHUNK_BYTES = 1024 * 1024
MAX_RESPONSE_BYTES = 64 * 1024


def _setting(name: str, default: str) -> str:
    return os.environ.get(name, default).strip()


def _timeout_seconds() -> float:
    try:
        return max(1.0, float(_setting("CLAMAV_TIMEOUT_S", "180")))
    except ValueError:
        return 180.0


def _port() -> int:
    try:
        return int(_setting("CLAMAV_PORT", "3310"))
    except ValueError:
        return 3310


def _result(
    status: str,
    *,
    infected: bool = False,
    signatures: list[str] | None = None,
    error: str | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "engine": ENGINE,
        "status": status,
        "infected": infected,
        "signatures": signatures or [],
    }
    if error:
        payload["error"] = error[:160]
    return payload


def parse_response(raw: bytes) -> dict[str, Any]:
    """Turn clamd's INSTREAM answer (``stream: OK`` / ``stream: <name> FOUND``) into facts."""
    text = raw.replace(b"\x00", b"\n").decode("utf-8", errors="replace")
    signatures: list[str] = []
    error: str | None = None
    clean = False
    for line in (part.strip() for part in text.splitlines()):
        if not line:
            continue
        body = line[len("stream:") :].strip() if line.startswith("stream:") else line
        if body == "OK":
            clean = True
        elif body.endswith("FOUND"):
            signature = body[: -len("FOUND")].strip()
            if signature:
                signatures.append(signature[:120])
        elif "ERROR" in body.upper():
            error = body[:200]
    if signatures:
        return _result("infected", infected=True, signatures=signatures[:10])
    if clean:
        return _result("clean")
    return _result("error", error=error or "unexpected ClamAV response")


async def scan_path(path: Path) -> dict[str, Any]:
    """Stream a file to the isolated ClamAV daemon (no execution, no third-party upload)."""
    host = _setting("CLAMAV_HOST", "")
    if not host:
        return _result("not_configured")
    raw = b""
    try:
        async with asyncio.timeout(_timeout_seconds()):
            reader, writer = await asyncio.open_connection(host, _port())
            try:
                writer.write(b"zINSTREAM\x00")
                await writer.drain()
                handle = await asyncio.to_thread(path.open, "rb")
                try:
                    while chunk := await asyncio.to_thread(handle.read, CHUNK_BYTES):
                        writer.write(struct.pack("!I", len(chunk)) + chunk)
                        await writer.drain()
                finally:
                    await asyncio.to_thread(handle.close)
                writer.write(struct.pack("!I", 0))
                await writer.drain()
                while len(raw) < MAX_RESPONSE_BYTES:
                    more = await reader.read(MAX_RESPONSE_BYTES - len(raw))
                    if not more:
                        break
                    raw += more
                    if b"\x00" in more:
                        break
            finally:
                writer.close()
                await writer.wait_closed()
    except TimeoutError:
        return _result("timeout", error="ClamAV did not answer in time")
    except (OSError, ValueError) as exc:
        return _result("unavailable", error=type(exc).__name__)
    return parse_response(raw)
