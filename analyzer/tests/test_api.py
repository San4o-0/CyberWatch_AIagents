from __future__ import annotations

import io
import threading
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import IO

import pytest
from fastapi.testclient import TestClient

from analyzer import main, static
from analyzer.main import app


def make_zip(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def track_temp_files(monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    created: list[Path] = []
    original = main._open_temp

    def tracking_open() -> IO[bytes]:
        handle = original()
        created.append(Path(handle.name))
        return handle

    monkeypatch.setattr(main, "_open_temp", tracking_open)
    return created


def test_analyze_reports_clamav_detection(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_scan(path: Path) -> dict[str, object]:
        return {
            "engine": "ClamAV",
            "status": "infected",
            "infected": True,
            "signatures": ["Eicar-Signature"],
        }

    monkeypatch.setattr(main.antivirus, "scan_path", fake_scan)
    with TestClient(main.app) as client:
        response = client.post("/analyze", content=b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR")
    assert response.status_code == 200
    assert response.json()["antivirus"] == {
        "engine": "ClamAV",
        "status": "infected",
        "infected": True,
        "signatures": ["Eicar-Signature"],
    }


def test_analyze_returns_report_and_removes_temp_file(monkeypatch: pytest.MonkeyPatch) -> None:
    created = track_temp_files(monkeypatch)
    payload = make_zip({"docs/invoice.pdf.exe": b"MZ" + b"\x00" * 64, "note.txt": b"hello"})

    with TestClient(main.app) as client:
        response = client.post("/analyze", content=payload)

    assert response.status_code == 200
    body = response.json()
    assert body["kind"] == "zip"
    assert body["archive"]["members"][0]["name"] == "docs/invoice.pdf.exe"
    assert len(body["sha256"]) == 64
    assert created and all(not path.exists() for path in created)


def test_empty_body_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    created = track_temp_files(monkeypatch)
    with TestClient(main.app) as client:
        response = client.post("/analyze", content=b"")
    assert response.status_code == 400
    assert all(not path.exists() for path in created)


def test_oversized_body_is_rejected_while_streaming(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(static, "MAX_INPUT_BYTES", 16)
    created = track_temp_files(monkeypatch)
    payload = make_zip({"a.txt": b"x" * 64})
    assert len(payload) > 16

    with TestClient(main.app) as client:
        response = client.post("/analyze", content=payload)

    assert response.status_code == 413
    assert all(not path.exists() for path in created)


def test_declared_length_over_limit_is_rejected_before_spooling(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(static, "MAX_INPUT_BYTES", 16)
    created = track_temp_files(monkeypatch)
    with TestClient(main.app) as client:
        response = client.post("/analyze", content=b"x" * 17)
    assert response.status_code == 413
    assert created == []


@pytest.mark.parametrize(
    ("declared", "expected"),
    [(None, False), ("", False), ("abc", False), ("-5", False), ("0", False), ("17", True)],
)
def test_declared_length_parser_tolerates_bad_headers(
    monkeypatch: pytest.MonkeyPatch, declared: str | None, expected: bool
) -> None:
    monkeypatch.setattr(static, "MAX_INPUT_BYTES", 16)
    assert main._declared_too_large(declared) is expected


def test_failed_analysis_still_removes_temp_file_and_releases_slot(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created = track_temp_files(monkeypatch)

    def broken_analysis(path: Path) -> dict[str, object]:
        raise RuntimeError("parser crashed")

    monkeypatch.setattr(static, "analyze_file", broken_analysis)
    with TestClient(main.app, raise_server_exceptions=False) as client:
        failed = client.post("/analyze", content=b"not an archive")
        assert failed.status_code == 500

        # The single analysis slot must be released even though the parser raised.
        monkeypatch.setattr(static, "analyze_file", lambda path: {"kind": "other"})
        ok = client.post("/analyze", content=b"plain text")
        assert ok.status_code == 200

    assert len(created) == 2
    assert all(not path.exists() for path in created)


def test_parallel_analyses_are_serialized(monkeypatch: pytest.MonkeyPatch) -> None:
    active = 0
    max_active = 0
    lock = threading.Lock()
    first_started = threading.Event()
    release_first = threading.Event()

    def slow_analysis(path: Path) -> dict[str, object]:
        nonlocal active, max_active
        with lock:
            active += 1
            max_active = max(max_active, active)
            index = active
        try:
            if index == 1:
                first_started.set()
                release_first.wait(3)
            time.sleep(0.05)
            return {"kind": "other", "size": path.stat().st_size}
        finally:
            with lock:
                active -= 1

    monkeypatch.setattr(static, "analyze_file", slow_analysis)

    def call() -> int:
        with TestClient(main.app) as client:
            return client.post("/analyze", content=b"sample").status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(call)
        assert first_started.wait(2)
        second = pool.submit(call)
        time.sleep(0.2)
        assert not second.done(), "second request must wait for the analysis slot"
        release_first.set()
        assert first.result(timeout=5) == 200
        assert second.result(timeout=5) == 200

    assert max_active == 1


def test_analyze_endpoint_streams_and_cleans_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    client = TestClient(app)
    response = client.post("/analyze", content=b"MZ" + b"\x00" * 64)
    assert response.status_code == 200
    assert response.json()["kind"] == "pe"
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("body", [b"", b"x" * 64])
def test_analyze_endpoint_limits(
    body: bytes, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    monkeypatch.setattr(static, "MAX_INPUT_BYTES", 32)
    response = TestClient(app).post("/analyze", content=body)
    assert response.status_code == (400 if not body else 413)
    assert list(tmp_path.iterdir()) == []
