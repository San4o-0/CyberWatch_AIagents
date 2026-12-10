from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from analyzer import static
from analyzer.main import app


def test_analyze_endpoint_streams_and_cleans_up(tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    client = TestClient(app)
    response = client.post("/analyze", content=b"MZ" + b"\x00" * 64)
    assert response.status_code == 200
    assert response.json()["kind"] == "pe"
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("body", [b"", b"x" * 64])
def test_analyze_endpoint_limits(body: bytes, tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    monkeypatch.setattr(static, "MAX_INPUT_BYTES", 32)
    response = TestClient(app).post("/analyze", content=body)
    assert response.status_code == (400 if not body else 413)
    assert list(tmp_path.iterdir()) == []
