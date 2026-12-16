from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select

from app.api import files as files_api
from app.config import settings
from app.db.models import FileJob
from app.services import file_jobs
from tests.integration.test_agent import FakeHub

PE_MAGIC = "4d5a90000300000004000000ffff0000"


def is_empty(folder: Path) -> bool:
    return not folder.exists() or not any(folder.iterdir())


@pytest.fixture
def quarantine(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    folder = tmp_path / "quarantine"
    monkeypatch.setattr(settings, "quarantine_dir", str(folder))
    monkeypatch.setattr(settings, "sandbox_poll_interval_s", 0)
    return folder


def static_pe(data: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "sha256": "a" * 64,
        "size": 128,
        "magic": PE_MAGIC,
        "kind": "pe",
        "pe": {"valid": True, "machine": "x86", "signed": False, "packed": False},
        "archive": None,
        "script": None,
        "antivirus": {
            "engine": "ClamAV",
            "status": "clean",
            "infected": False,
            "signatures": [],
        },
        **(data or {}),
    }


def use(monkeypatch: pytest.MonkeyPatch, responses: dict[str, Any], static: dict | None) -> FakeHub:  # type: ignore[type-arg]
    hub = FakeHub(responses)
    monkeypatch.setattr(files_api, "mcp_hub", hub)

    async def fake_analyzer(path: Path) -> dict[str, Any] | None:
        assert not is_empty(path.parent)
        return static

    monkeypatch.setattr(file_jobs, "analyze_with_service", fake_analyzer)
    return hub


async def login(client: AsyncClient, email: str = "sandbox@example.com") -> dict[str, str]:
    response = await client.post(
        "/auth/register", json={"email": email, "password": "StrongPass123!"}
    )
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


async def upload(
    client: AsyncClient, headers: dict[str, str], name: str = "invoice.exe", **flags: str
) -> dict[str, Any]:
    response = await client.post(
        "/files/analyze",
        files={"file": (name, b"MZ" + b"\x00" * 126, "application/octet-stream")},
        data=flags,
        headers=headers,
    )
    assert response.status_code == 200, response.text
    return response.json()


async def test_virustotal_flow_from_upload_to_verdict(
    api_client: AsyncClient, monkeypatch: pytest.MonkeyPatch, quarantine: Path
) -> None:
    seen_in_quarantine: list[bool] = []

    def accept(tool: str, args: dict[str, Any]) -> dict[str, Any]:
        assert tool == "vt_upload_file"
        seen_in_quarantine.append(Path(args["path"]).is_file())
        assert args["file_name"] == "invoice.exe"
        return {"submitted": True, "analysis_id": "YWJjZGVmZ2g="}

    hub = use(
        monkeypatch,
        {
            "vt_file_report": {"found": False},
            "vt_upload_file": accept,
            "vt_analysis": {"completed": True, "status": "completed", "malicious": 51},
        },
        static_pe(),
    )
    headers = await login(api_client)

    started = await upload(api_client, headers, send_virustotal="true")
    assert started["status"] == "running"
    assert started["virustotal"]["state"] == "uploading"
    assert "triage" not in started
    assert seen_in_quarantine == [True]
    assert is_empty(quarantine)

    done = (await api_client.get(f"/files/jobs/{started['id']}", headers=headers)).json()
    assert done["status"] == "completed"
    assert done["report"]["risk_level"] == "high"
    signal_ids = {finding["signal_id"] for finding in done["report"]["findings"]}
    assert "vt_file_reputation" in signal_ids
    assert "triage" not in done
    assert hub.count("vt_analysis") == 1

    history = (await api_client.get("/checks", headers=headers)).json()
    assert history[0]["kind"] == "file"
    assert history[0]["risk_level"] == "high"


async def test_known_file_is_not_uploaded_again(
    api_client: AsyncClient, monkeypatch: pytest.MonkeyPatch, quarantine: Path
) -> None:
    hub = use(
        monkeypatch,
        {"vt_file_report": {"found": True, "malicious": 0, "suspicious": 0}},
        static_pe(),
    )
    headers = await login(api_client)
    result = await upload(api_client, headers, send_virustotal="true")

    assert hub.count("vt_upload_file") == 0
    assert result["virustotal"]["state"] == "known"
    assert result["status"] == "completed"
    assert result["report"]["risk_level"] == "low"


async def test_without_consent_nothing_leaves_the_server(
    api_client: AsyncClient, monkeypatch: pytest.MonkeyPatch, quarantine: Path
) -> None:
    hub = use(monkeypatch, {"vt_file_report": {"found": False}}, static_pe())
    headers = await login(api_client)
    result = await upload(api_client, headers)

    assert [call[0] for call in hub.calls] == ["vt_file_report"]
    assert is_empty(quarantine)
    assert result["report"]["risk_level"] == "unknown"


async def test_archive_member_is_named_in_findings(
    api_client: AsyncClient, monkeypatch: pytest.MonkeyPatch, quarantine: Path
) -> None:
    member = {
        "name": "docs/invoice.pdf.exe",
        "size": 128,
        "sha256": "b" * 64,
        "magic": PE_MAGIC,
        "depth": 1,
        "pe": {
            "valid": True,
            "packed": True,
            "packer_hints": ["UPX1"],
            "suspicious_apis": {
                "injection": ["VirtualAllocEx", "WriteProcessMemory"],
                "keylogger": [],
                "downloader": [],
            },
        },
    }
    archive = {
        "sha256": "c" * 64,
        "magic": "504b0304",
        "kind": "zip",
        "pe": None,
        "script": None,
        "archive": {
            "format": "zip",
            "encrypted": True,
            "password_used": "infected",
            "members": [member],
        },
    }
    hub = use(monkeypatch, {"vt_file_report": {"found": False}}, archive)
    headers = await login(api_client)
    result = await upload(api_client, headers, name="docs.zip")

    texts = [finding["text"] for finding in result["report"]["findings"]]
    assert result["report"]["risk_level"] == "high"
    assert any("docs/invoice.pdf.exe" in text for text in texts)
    assert any(call == ("vt_file_report", {"sha256": "b" * 64}) for call in hub.calls)
    assert result["static"]["archive"]["password_used"] == "infected"


async def test_size_limit_and_job_isolation(
    api_client: AsyncClient, monkeypatch: pytest.MonkeyPatch, quarantine: Path
) -> None:
    use(monkeypatch, {"vt_file_report": {"found": False}}, static_pe())
    owner = await login(api_client, "owner@example.com")
    job = await upload(api_client, owner)
    stranger = await login(api_client, "stranger@example.com")
    assert (await api_client.get(f"/files/jobs/{job['id']}", headers=stranger)).status_code == 404

    monkeypatch.setattr(settings, "max_upload_mb", 1)
    too_big = await api_client.post(
        "/files/analyze",
        files={"file": ("big.bin", b"\x00" * (1024 * 1024 + 1))},
        headers=owner,
    )
    assert too_big.status_code == 413


async def test_same_file_is_not_submitted_twice(
    api_client: AsyncClient, monkeypatch: pytest.MonkeyPatch, quarantine: Path
) -> None:
    hub = use(
        monkeypatch,
        {
            "vt_file_report": {"found": False},
            "vt_upload_file": {"submitted": True, "analysis_id": "YWJjZGVmZ2g="},
            "vt_analysis": {"completed": False, "status": "queued"},
        },
        static_pe(),
    )
    headers = await login(api_client)

    first = await upload(api_client, headers, send_virustotal="true")
    second = await upload(api_client, headers, send_virustotal="true")

    assert second["id"] == first["id"]
    assert second["reused"] is True
    assert first["reused"] is False
    assert hub.count("vt_upload_file") == 1
    assert is_empty(quarantine)
    history = (await api_client.get("/checks", headers=headers)).json()
    assert len(history) == 1


async def test_new_consent_starts_a_new_job(
    api_client: AsyncClient, monkeypatch: pytest.MonkeyPatch, quarantine: Path
) -> None:
    hub = use(
        monkeypatch,
        {
            "vt_file_report": {"found": False},
            "vt_upload_file": {"submitted": True, "analysis_id": "YWJjZGVmZ2g="},
            "vt_analysis": {"completed": False, "status": "queued"},
        },
        static_pe(),
    )
    headers = await login(api_client)

    local_only = await upload(api_client, headers)
    with_virustotal = await upload(api_client, headers, send_virustotal="true")
    again_local = await upload(api_client, headers)

    assert with_virustotal["id"] != local_only["id"]
    assert with_virustotal["reused"] is False
    assert again_local["reused"] is True
    assert again_local["id"] in {local_only["id"], with_virustotal["id"]}
    assert hub.count("vt_upload_file") == 1


async def test_script_upload_reports_suspicious_commands(
    api_client: AsyncClient, monkeypatch: pytest.MonkeyPatch, quarantine: Path
) -> None:
    static = {
        "sha256": "a" * 64,
        "size": 64,
        "magic": "406563686f206f6666",
        "kind": "other",
        "pe": None,
        "archive": None,
        "script": {
            "language": "batch",
            "lines": 3,
            "truncated": False,
            "indicators": [
                {"kind": "encoded_command", "line": 2, "match": "-EncodedCommand"},
                {"kind": "download", "line": 3, "match": "curl"},
            ],
        },
    }
    use(monkeypatch, {"vt_file_report": {"found": False}}, static)
    headers = await login(api_client, "script@example.com")
    result = await upload(api_client, headers, name="update.bat")

    assert result["status"] == "completed"
    assert result["report"]["risk_level"] == "high"
    signal_ids = {finding["signal_id"] for finding in result["report"]["findings"]}
    assert {"file_script", "script_encoded_command", "script_download"} <= signal_ids
    find = {finding["signal_id"]: finding["text"] for finding in result["report"]["findings"]}
    assert "закодована" in find["script_encoded_command"]
    assert "рядок 2" in find["script_encoded_command"]
    assert result["static"]["script"]["language"] == "batch"
    assert len(result["static"]["script"]["indicators"]) == 2
    recommendations = " ".join(result["report"]["recommendations"])
    assert "не запускайте його" in recommendations
    assert is_empty(quarantine)


async def test_clamav_detection_makes_file_high_risk(
    api_client: AsyncClient, monkeypatch: pytest.MonkeyPatch, quarantine: Path
) -> None:
    static = {
        "sha256": "a" * 64,
        "size": 68,
        "magic": "58354f2150254041",
        "kind": "other",
        "pe": None,
        "archive": None,
        "script": None,
        "antivirus": {
            "engine": "ClamAV",
            "status": "infected",
            "infected": True,
            "signatures": ["Eicar-Signature"],
        },
    }
    use(monkeypatch, {"vt_file_report": {"found": False}}, static)
    headers = await login(api_client, "clamav@example.com")
    result = await upload(api_client, headers, name="eicar.com.txt")

    assert result["status"] == "completed"
    assert result["report"]["risk_level"] == "high"
    findings = {finding["signal_id"]: finding["text"] for finding in result["report"]["findings"]}
    assert "antivirus_detection" in findings
    assert "ClamAV" in findings["antivirus_detection"]
    assert "Eicar-Signature" in findings["antivirus_detection"]
    assert result["static"]["antivirus"] == {
        "engine": "ClamAV",
        "status": "infected",
        "infected": True,
        "signatures": ["Eicar-Signature"],
    }
    assert any("Антивірус виявив загрозу" in item for item in result["report"]["recommendations"])
    assert is_empty(quarantine)


async def test_unavailable_clamav_is_reported_as_a_warning(
    api_client: AsyncClient, monkeypatch: pytest.MonkeyPatch, quarantine: Path
) -> None:
    static = static_pe(
        {
            "script": None,
            "antivirus": {
                "engine": "ClamAV",
                "status": "unavailable",
                "infected": False,
                "signatures": [],
            },
        }
    )
    use(monkeypatch, {"vt_file_report": {"found": True, "malicious": 0, "suspicious": 0}}, static)
    headers = await login(api_client, "clamav-down@example.com")
    result = await upload(api_client, headers, name="tool.exe")

    assert result["report"]["risk_level"] == "low"
    assert any("ClamAV" in warning and "недоступний" in warning for warning in result["warnings"])
    assert result["static"]["antivirus"]["status"] == "unavailable"


async def test_old_cached_job_without_script_report_is_reanalyzed(
    api_client: AsyncClient, monkeypatch: pytest.MonkeyPatch, quarantine: Path
) -> None:
    old_static = static_pe()
    old_static.pop("script")
    use(monkeypatch, {"vt_file_report": {"found": False}}, old_static)
    headers = await login(api_client, "upgrade@example.com")
    first = await upload(api_client, headers, name="update.bat")

    use(monkeypatch, {"vt_file_report": {"found": False}}, static_pe())
    second = await upload(api_client, headers, name="update.bat")

    assert second["id"] != first["id"]
    assert second["reused"] is False
    assert second["static"]["script"] is None
    assert is_empty(quarantine)


async def test_foreign_conversation_does_not_create_an_orphan_job(
    api_client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    quarantine: Path,
    session_factory: Any,
) -> None:
    hub = use(
        monkeypatch,
        {
            "vt_file_report": {"found": False},
            "vt_upload_file": {"submitted": True, "analysis_id": "YWJjZGVmZ2g="},
            "vt_analysis": {"completed": False, "status": "queued"},
        },
        static_pe(),
    )
    owner = await login(api_client, "owner-jobs@example.com")
    stranger = await login(api_client, "stranger-jobs@example.com")
    foreign_chat = str(uuid.uuid4())
    await upload(api_client, owner, conversation_id=foreign_chat)

    response = await api_client.post(
        "/files/analyze",
        files={"file": ("stranger.exe", b"MZ" + b"\x00" * 126, "application/octet-stream")},
        data={"conversation_id": foreign_chat, "send_virustotal": "true"},
        headers=stranger,
    )

    assert response.status_code == 404
    async with session_factory() as session:
        jobs = await session.scalar(select(func.count()).select_from(FileJob))
    assert jobs == 1
    assert hub.count("vt_upload_file") == 0
    assert is_empty(quarantine)
