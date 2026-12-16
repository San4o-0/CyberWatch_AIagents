from __future__ import annotations

import asyncio
import struct
from pathlib import Path
from typing import Any

import pytest

from analyzer import antivirus


def run_fake_clamd(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, response: bytes, content: bytes
) -> tuple[dict[str, Any], list[tuple[bytes, bytes]]]:
    path = tmp_path / "sample.bin"
    path.write_bytes(content)
    received: list[tuple[bytes, bytes]] = []

    async def scenario() -> dict[str, Any]:
        async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            command = await reader.readuntil(b"\x00")
            payload = bytearray()
            while True:
                header = await reader.readexactly(4)
                size = struct.unpack("!I", header)[0]
                if size == 0:
                    break
                payload.extend(await reader.readexactly(size))
            received.append((command, bytes(payload)))
            writer.write(response)
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        monkeypatch.setenv("CLAMAV_HOST", "127.0.0.1")
        monkeypatch.setenv("CLAMAV_PORT", str(port))
        monkeypatch.setenv("CLAMAV_TIMEOUT_S", "5")
        try:
            return await antivirus.scan_path(path)
        finally:
            server.close()
            await server.wait_closed()

    return asyncio.run(scenario()), received


def test_clean_file_is_streamed_and_reported(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    result, received = run_fake_clamd(
        monkeypatch, tmp_path, b"stream: OK\x00", b"@echo off\r\necho hello\r\n"
    )
    assert result == {
        "engine": "ClamAV",
        "status": "clean",
        "infected": False,
        "signatures": [],
    }
    assert received == [(b"zINSTREAM\x00", b"@echo off\r\necho hello\r\n")]


def test_found_signatures_mark_file_infected(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    response = b"stream: Win.Test.EICAR_HDB-1 FOUND\x00stream: Eicar-Signature FOUND\x00"
    result, _ = run_fake_clamd(monkeypatch, tmp_path, response, b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$")
    assert result["status"] == "infected"
    assert result["infected"] is True
    assert result["signatures"] == ["Win.Test.EICAR_HDB-1", "Eicar-Signature"]


def test_clamd_error_is_not_reported_as_clean(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    result, _ = run_fake_clamd(
        monkeypatch, tmp_path, b"stream: INSTREAM size limit exceeded. ERROR\x00", b"data"
    )
    assert result["status"] == "error"
    assert result["infected"] is False
    assert result["signatures"] == []
    assert "ERROR" in result["error"]


def test_unavailable_clamd_degrades_honestly(monkeypatch: pytest.MonkeyPatch) -> None:
    async def refuse(*args: object, **kwargs: object) -> object:
        raise ConnectionRefusedError("clamd is down")

    monkeypatch.setenv("CLAMAV_HOST", "127.0.0.1")
    monkeypatch.setenv("CLAMAV_PORT", "3310")
    monkeypatch.setenv("CLAMAV_TIMEOUT_S", "1")
    monkeypatch.setattr(antivirus.asyncio, "open_connection", refuse)
    result = asyncio.run(antivirus.scan_path(Path(__file__)))
    assert result["status"] == "unavailable"
    assert result["infected"] is False


def test_missing_host_means_not_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CLAMAV_HOST", raising=False)
    result = asyncio.run(antivirus.scan_path(Path(__file__)))
    assert result["status"] == "not_configured"
    assert result["infected"] is False


def test_parse_response_handles_ok_and_garbage() -> None:
    assert antivirus.parse_response(b"stream: OK\n")["status"] == "clean"
    garbage = antivirus.parse_response(b"something unexpected")
    assert garbage["status"] == "error"
    assert garbage["infected"] is False
