from __future__ import annotations

from pathlib import Path

import httpx
import pytest
import respx

from mcp_servers.common.errors import ToolError
from mcp_servers.common.quarantine import neutral_name, read_quarantined
from mcp_servers.triage import server as triage
from mcp_servers.virustotal import server as virustotal

SAMPLE = b"MZ" + b"\x00" * 128


@pytest.fixture
def quarantined(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("QUARANTINE_DIR", str(tmp_path))
    monkeypatch.delenv("MCP_ENV_FILE", raising=False)
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "vt-key")
    monkeypatch.setenv("TRIAGE_API_KEY", "triage-key")
    monkeypatch.setattr(virustotal.RATE_LIMITER, "window_s", 0)
    monkeypatch.setattr(triage.RATE_LIMITER, "min_interval_s", 0)
    path = tmp_path / "job.bin"
    path.write_bytes(SAMPLE)
    return path


def test_quarantine_rejects_files_outside(quarantined: Path) -> None:
    outside = quarantined.parent.parent / "secret.txt"
    for candidate in (str(outside), str(quarantined.parent / ".." / "secret.txt")):
        with pytest.raises(ToolError):
            read_quarantined(candidate)
    assert read_quarantined(str(quarantined)) == SAMPLE


def test_neutral_name_hides_original_file_name() -> None:
    assert neutral_name("Рахунок Іванова.pdf.exe") == "sample.exe"
    assert neutral_name("no-extension") == "sample.bin"
    assert neutral_name("weird.ex e") == "sample.bin"


async def test_vt_upload_sends_neutral_name(quarantined: Path) -> None:
    with respx.mock:
        route = respx.post("https://www.virustotal.com/api/v3/files").mock(
            return_value=httpx.Response(200, json={"data": {"type": "analysis", "id": "YWJjZA=="}})
        )
        result = await virustotal.vt_upload_file(str(quarantined), "Рахунок.pdf.exe")
    body = route.calls.last.request.content
    assert result["analysis_id"] == "YWJjZA=="
    assert len(result["sha256"]) == 64
    assert b'filename="sample.exe"' in body
    assert "Рахунок".encode() not in body


async def test_vt_analysis_completed(quarantined: Path) -> None:
    with respx.mock:
        respx.get("https://www.virustotal.com/api/v3/analyses/YWJjZA==").mock(
            return_value=httpx.Response(
                200,
                json={
                    "data": {"attributes": {"status": "completed", "stats": {"malicious": 40}}},
                    "meta": {"file_info": {"sha256": "f" * 64}},
                },
            )
        )
        result = await virustotal.vt_analysis("YWJjZA==")
    assert result["completed"] is True
    assert result["malicious"] == 40
    assert result["sha256"] == "f" * 64


async def test_triage_submit_status_and_report(quarantined: Path) -> None:
    with respx.mock:
        submit = respx.post("https://tria.ge/api/v0/samples").mock(
            return_value=httpx.Response(200, json={"id": "251210-abc123", "status": "pending"})
        )
        respx.get("https://tria.ge/api/v0/samples/251210-abc123").mock(
            return_value=httpx.Response(200, json={"status": "reported"})
        )
        respx.get("https://tria.ge/api/v0/samples/251210-abc123/overview.json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "analysis": {"score": 10, "family": ["agenttesla"], "tags": ["stealer"]},
                    "signatures": [
                        {"name": "Reads browser passwords", "score": 8},
                        {"name": "Checks locale", "score": 1},
                    ],
                },
            )
        )
        submitted = await triage.triage_submit(str(quarantined), "invoice.exe")
        status = await triage.triage_status("251210-abc123")
        report = await triage.triage_report("251210-abc123")

    request = submit.calls.last.request
    assert request.headers["authorization"] == "Bearer triage-key"
    assert b'name="_json"' in request.content
    assert submitted["sample_id"] == "251210-abc123"
    assert status["reported"] is True
    assert report["score"] == 10
    assert report["family"] == ["agenttesla"]
    assert report["signatures"][0] == {"name": "Reads browser passwords", "score": 8}


async def test_triage_without_key_is_not_configured(
    quarantined: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("TRIAGE_API_KEY")
    assert (await triage.triage_configured()) == {"configured": False}
    result = await triage.triage_submit(str(quarantined), "a.exe")
    assert result["error"]["code"] == "not_configured"


async def test_large_file_uses_issued_upload_url(
    quarantined: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(virustotal, "DIRECT_UPLOAD_BYTES", 16)
    with respx.mock:
        respx.get("https://www.virustotal.com/api/v3/files/upload_url").mock(
            return_value=httpx.Response(
                200, json={"data": "https://bigfiles.virustotal.com/_ah/upload/big-token/"}
            )
        )
        upload = respx.post("https://bigfiles.virustotal.com/_ah/upload/big-token/").mock(
            return_value=httpx.Response(
                200, json={"data": {"type": "analysis", "id": "YmlnZmlsZQ=="}}
            )
        )
        result = await virustotal.vt_upload_file(str(quarantined), "setup.exe")
    assert upload.called
    assert result["analysis_id"] == "YmlnZmlsZQ=="


@pytest.mark.parametrize(
    "issued",
    [
        "https://evil.example/upload",
        "https://virustotal.com.evil.example/_ah/upload/x/",
        "https://www.virustotal.com@evil.example/_ah/upload/x/",
        "http://bigfiles.virustotal.com/_ah/upload/x/",
    ],
)
async def test_foreign_upload_url_is_rejected(
    quarantined: Path, monkeypatch: pytest.MonkeyPatch, issued: str
) -> None:
    monkeypatch.setattr(virustotal, "DIRECT_UPLOAD_BYTES", 16)
    with respx.mock:
        respx.get("https://www.virustotal.com/api/v3/files/upload_url").mock(
            return_value=httpx.Response(200, json={"data": issued})
        )
        result = await virustotal.vt_upload_file(str(quarantined), "setup.exe")
    assert result["error"]["code"] == "unavailable"
