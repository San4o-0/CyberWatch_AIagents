from __future__ import annotations

import asyncio
import hashlib
import logging
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
from fastapi import UploadFile
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.agent.collection import ToolCaller, snapshot_warning
from app.agent.explanation import template_report
from app.analysis.files import (
    EXECUTABLE_EXTENSIONS,
    RARE_EXECUTABLE_EXTENSIONS,
    SCRIPT_EXTENSIONS,
    archive_members,
    file_name_signals,
    sandbox_signals,
    static_signals,
    vt_file_signals,
    with_member,
)
from app.analysis.risk_score import RiskSignal, risk_score
from app.config import settings
from app.db.models import Check, FileJob
from app.enums import CheckKind
from app.mcp_client.client import McpHub
from app.schemas.chat import Report
from app.schemas.files import FileJobOut

logger = logging.getLogger("cyberwatch.files")

MAX_MEMBER_LOOKUPS = 3
PENDING_STATES = {"queued", "submitted", "uploading"}
CHUNK_BYTES = 1024 * 1024
REUSE_WINDOW = timedelta(hours=1)
_RISKY_EXTENSIONS = EXECUTABLE_EXTENSIONS | SCRIPT_EXTENSIONS | RARE_EXECUTABLE_EXTENSIONS


class _KeyedLocks:
    """Serialises uploads of the same file by the same user inside one backend process."""

    def __init__(self) -> None:
        self._locks: dict[tuple[uuid.UUID, str], asyncio.Lock] = {}
        self._holders: dict[tuple[uuid.UUID, str], int] = {}

    @asynccontextmanager
    async def hold(self, user_id: uuid.UUID, digest: str) -> AsyncIterator[None]:
        key = (user_id, digest)
        lock = self._locks.setdefault(key, asyncio.Lock())
        self._holders[key] = self._holders.get(key, 0) + 1
        try:
            async with lock:
                yield
        finally:
            self._holders[key] -= 1
            if not self._holders[key]:
                del self._holders[key]
                del self._locks[key]


upload_locks = _KeyedLocks()


def _covers(part: dict[str, Any] | None) -> bool:
    return bool(part and part.get("requested") and part.get("state") != "failed")


async def find_reusable_job(
    session: AsyncSession,
    user_id: uuid.UUID,
    digest: str,
    *,
    send_virustotal: bool,
    send_triage: bool,
) -> FileJob | None:
    """Return a recent job for the same file that already covers the requested consents."""
    jobs = await session.scalars(
        select(FileJob)
        .where(
            FileJob.user_id == user_id,
            FileJob.sha256 == digest,
            FileJob.created_at >= datetime.now(UTC) - REUSE_WINDOW,
            FileJob.status != "failed",
        )
        .order_by(FileJob.created_at.desc())
    )
    for job in jobs:
        if send_virustotal and not _covers(job.virustotal):
            continue
        if send_triage and not _covers(job.triage):
            continue
        return job
    return None


async def _chunks(path: Path) -> AsyncIterator[bytes]:
    handle = await asyncio.to_thread(path.open, "rb")
    try:
        while chunk := await asyncio.to_thread(handle.read, CHUNK_BYTES):
            yield chunk
    finally:
        await asyncio.to_thread(handle.close)


async def analyze_with_service(path: Path) -> dict[str, Any] | None:
    try:
        async with httpx.AsyncClient(timeout=180.0) as client:
            response = await client.post(
                f"{settings.analyzer_url.rstrip('/')}/analyze",
                content=_chunks(path),
                headers={"Content-Type": "application/octet-stream"},
            )
        if response.status_code != 200:
            return None
        payload = response.json()
    except (httpx.HTTPError, ValueError, OSError):
        logger.warning("Static analyzer is unavailable")
        return None
    return payload if isinstance(payload, dict) else None


async def analyzer_available() -> bool:
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            response = await client.get(f"{settings.analyzer_url.rstrip('/')}/health")
    except httpx.HTTPError:
        return False
    return response.status_code == 200


def display_name(file_name: str) -> str:
    cleaned = "".join(char for char in file_name if char.isprintable()).strip()
    return cleaned[:255] or "файл без назви"


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _is_risky_member(member: dict[str, Any]) -> bool:
    name = str(member.get("name") or "").lower()
    extension = name.rsplit(".", 1)[-1] if "." in name else ""
    return str(member.get("magic") or "").startswith("4d5a") or extension in _RISKY_EXTENSIONS


async def _lookup_members(caller: ToolCaller, static: dict[str, Any]) -> dict[str, Any]:
    lookups: dict[str, Any] = {}
    for member in archive_members(static):
        digest = str(member.get("sha256") or "")
        if len(lookups) >= MAX_MEMBER_LOOKUPS or len(digest) != 64 or not _is_risky_member(member):
            continue
        result = await caller.call("vt_file_report", {"sha256": digest})
        if result.ok and isinstance(result.data, dict):
            lookups[digest] = {**result.data, "member": member.get("name")}
    return lookups


def quarantine_path(job_id: uuid.UUID) -> Path:
    return Path(settings.quarantine_dir) / f"{job_id.hex}.bin"


def remove_file(path: Path) -> None:
    path.unlink(missing_ok=True)


async def save_upload(upload: UploadFile, path: Path, limit: int) -> tuple[str, int] | None:
    await asyncio.to_thread(path.parent.mkdir, parents=True, exist_ok=True)
    handle = await asyncio.to_thread(path.open, "wb")
    digest = hashlib.sha256()
    size = 0
    try:
        while chunk := await upload.read(CHUNK_BYTES):
            size += len(chunk)
            if size > limit:
                return None
            digest.update(chunk)
            await asyncio.to_thread(handle.write, chunk)
    finally:
        await asyncio.to_thread(handle.close)
        if size > limit:
            await asyncio.to_thread(remove_file, path)
    await asyncio.to_thread(path.chmod, 0o600)
    return digest.hexdigest(), size


def needs_submission(job: FileJob) -> bool:
    return "uploading" in {job.virustotal.get("state"), job.triage.get("state")}


async def submit_in_background(
    job_id: uuid.UUID,
    path: Path,
    session_factory: async_sessionmaker[AsyncSession],
    hub: McpHub,
) -> None:
    try:
        async with session_factory() as session:
            job = await session.get(FileJob, job_id)
            if job is None:
                return
            virustotal = dict(job.virustotal)
            triage = dict(job.triage)
            if virustotal.get("state") == "uploading":
                result = await hub.call(
                    "vt_upload_file", {"path": str(path), "file_name": job.file_name}
                )
                if result.ok and isinstance(result.data, dict) and result.data.get("analysis_id"):
                    virustotal.update(state="queued", analysis_id=result.data["analysis_id"])
                else:
                    virustotal.update(
                        state="failed", error=result.error_message or "не прийняв файл"
                    )
            if triage.get("state") == "uploading":
                result = await hub.call(
                    "triage_submit", {"path": str(path), "file_name": job.file_name}
                )
                if result.ok and isinstance(result.data, dict) and result.data.get("sample_id"):
                    triage.update(state="submitted", sample_id=result.data["sample_id"])
                else:
                    triage.update(state="failed", error=result.error_message or "не прийняв файл")
            job.virustotal = virustotal
            job.triage = triage
            _finalize(job, datetime.now(UTC))
            await _sync_check(session, job)
            await session.commit()
    except Exception:
        logger.exception("Background file submission failed")
    finally:
        await asyncio.to_thread(remove_file, path)


def _finalize(job: FileJob, now: datetime) -> None:
    states = [job.virustotal.get("state"), job.triage.get("state")]
    if any(state in PENDING_STATES for state in states):
        job.status = "running"
        job.next_poll_at = now + timedelta(seconds=settings.sandbox_poll_interval_s)
        return
    degraded = any(state in {"failed", "timeout"} for state in states) or not job.static_report.get(
        "sha256"
    )
    job.status = "partial" if degraded else "completed"
    job.next_poll_at = None


def build_report(job: FileJob) -> tuple[Report, list[str]]:
    static = job.static_report or {}
    virustotal = job.virustotal or {}
    triage = job.triage or {}
    signals: list[RiskSignal] = [
        *file_name_signals(job.file_name, str(static.get("magic") or "")),
        *static_signals(static),
    ]
    answered: list[str] = []
    warnings: list[str] = []

    lookup = virustotal.get("lookup") or {}
    analysis = virustotal.get("analysis")
    if isinstance(analysis, dict):
        signals.extend(vt_file_signals({"found": True, **analysis}))
        answered.append("VirusTotal")
    elif lookup.get("found"):
        signals.extend(vt_file_signals(lookup))
        answered.append("VirusTotal")
    for data in (static.get("member_lookups") or {}).values():
        if isinstance(data, dict) and data.get("found"):
            signals.extend(with_member(item, data.get("member")) for item in vt_file_signals(data))
            answered.append("VirusTotal")
    if triage.get("state") == "reported":
        signals.extend(sandbox_signals(triage))
        answered.append("Triage")

    if virustotal.get("snapshot_at"):
        warnings.append(snapshot_warning(str(virustotal["snapshot_at"])))
    if not static.get("sha256"):
        warnings.append("Статичний аналіз тимчасово недоступний")
    vt_state = virustotal.get("state")
    if vt_state is None and not lookup.get("found"):
        warnings.append("VirusTotal ще не бачив цього файлу")
    elif vt_state == "uploading":
        warnings.append("Файл ще надсилається у VirusTotal")
    elif vt_state == "queued":
        warnings.append("VirusTotal ще аналізує файл")
    elif vt_state in {"failed", "timeout"}:
        warnings.append(f"VirusTotal: {virustotal.get('error') or 'аналіз не завершився'}")
    triage_state = triage.get("state")
    if triage_state == "uploading":
        warnings.append("Файл ще надсилається в пісочницю Triage")
    elif triage_state == "submitted":
        warnings.append("Пісочниця Triage ще запускає файл в ізольованій VM")
    elif triage_state in {"failed", "timeout"}:
        warnings.append(f"Triage: {triage.get('error') or 'аналіз не завершився'}")

    failed = [
        name
        for name, state in (("VirusTotal", vt_state), ("Triage", triage_state))
        if state in {"failed", "timeout"}
    ]
    risk = risk_score(signals, answered, failed)
    return template_report(risk, kind=CheckKind.FILE, warnings=warnings), warnings


async def _sync_check(session: AsyncSession, job: FileJob) -> None:
    report, _ = build_report(job)
    check = await session.get(Check, job.check_id) if job.check_id else None
    if check is None:
        check = Check(
            user_id=job.user_id,
            kind=CheckKind.FILE.value,
            target_display=job.file_name,
            target_hash=job.sha256,
            risk_level=report.risk_level.value,
            report=report.model_dump(mode="json"),
            sources=report.sources,
        )
        session.add(check)
        await session.flush()
        job.check_id = check.id
        return
    check.risk_level = report.risk_level.value
    check.report = report.model_dump(mode="json")
    check.sources = report.sources


async def create_job(
    session: AsyncSession,
    hub: McpHub,
    user_id: uuid.UUID,
    job_id: uuid.UUID,
    file_name: str,
    path: Path,
    digest: str,
    size: int,
    *,
    send_virustotal: bool,
    send_triage: bool,
) -> FileJob:
    static = await analyze_with_service(path) or {}

    caller = ToolCaller(hub, session, max_calls=1 + MAX_MEMBER_LOOKUPS)
    lookup = await caller.call("vt_file_report", {"sha256": digest})
    virustotal: dict[str, Any] = {"requested": send_virustotal}
    if lookup.ok and isinstance(lookup.data, dict):
        virustotal["lookup"] = lookup.data
    if lookup.snapshot_at:
        virustotal["snapshot_at"] = lookup.snapshot_at
    if static:
        static["member_lookups"] = await _lookup_members(caller, static)

    known = bool(virustotal.get("lookup", {}).get("found"))
    if send_virustotal:
        virustotal["state"] = "known" if known else "uploading"
    triage: dict[str, Any] = {"requested": send_triage}
    if send_triage:
        triage["state"] = "uploading"

    job = FileJob(
        id=job_id,
        user_id=user_id,
        sha256=digest,
        file_name=display_name(file_name),
        size=size,
        status="running",
        static_report=static,
        virustotal=virustotal,
        triage=triage,
    )
    _finalize(job, datetime.now(UTC))
    session.add(job)
    await session.flush()
    await _sync_check(session, job)
    await session.commit()
    return job


async def refresh_job(session: AsyncSession, hub: McpHub, job: FileJob) -> FileJob:
    if job.status != "running":
        return job
    now = datetime.now(UTC)
    next_poll = _aware(job.next_poll_at)
    if next_poll is not None and next_poll > now:
        return job

    virustotal = dict(job.virustotal or {})
    triage = dict(job.triage or {})
    if virustotal.get("state") == "queued":
        result = await hub.call("vt_analysis", {"analysis_id": virustotal.get("analysis_id", "")})
        if result.ok and isinstance(result.data, dict) and result.data.get("completed"):
            virustotal.update(state="completed", analysis=result.data)
        elif not result.ok and result.error_code not in {"rate_limited", "timeout"}:
            virustotal.update(state="failed", error=result.error_message)
    if triage.get("state") == "submitted":
        status = await hub.call("triage_status", {"sample_id": triage.get("sample_id", "")})
        data = status.data if status.ok and isinstance(status.data, dict) else {}
        if data.get("reported"):
            report = await hub.call("triage_report", {"sample_id": triage.get("sample_id", "")})
            if report.ok and isinstance(report.data, dict):
                triage.update(state="reported", report=report.data)
            else:
                triage.update(state="failed", error=report.error_message)
        elif data.get("failed"):
            triage.update(state="failed", error="пісочниця не змогла проаналізувати файл")

    created = _aware(job.created_at) or now
    if now - created > timedelta(minutes=settings.sandbox_timeout_minutes):
        for record in (virustotal, triage):
            if record.get("state") in PENDING_STATES:
                record.update(state="timeout", error="аналіз не завершився вчасно")

    job.virustotal = virustotal
    job.triage = triage
    _finalize(job, now)
    await _sync_check(session, job)
    await session.commit()
    return job


def _static_summary(static: dict[str, Any]) -> dict[str, Any]:
    pe = static.get("pe") if isinstance(static.get("pe"), dict) else None
    archive = static.get("archive") if isinstance(static.get("archive"), dict) else None
    return {
        "available": bool(static.get("sha256")),
        "kind": static.get("kind"),
        "pe": {
            key: pe.get(key)
            for key in ("machine", "dll", "subsystem", "compiled_at", "signed", "packed")
        }
        if pe and pe.get("valid")
        else None,
        "archive": {
            key: archive.get(key)
            for key in (
                "format",
                "encrypted",
                "password_used",
                "members_total",
                "truncated",
                "bomb_suspected",
            )
        }
        if archive
        else None,
        "members": [
            {"name": member.get("name"), "size": member.get("size"), "sha256": member.get("sha256")}
            for member in archive_members(static)[:50]
        ],
    }


def job_out(job: FileJob, *, reused: bool = False) -> FileJobOut:
    report, warnings = build_report(job)
    virustotal = job.virustotal or {}
    analysis = virustotal.get("analysis") or virustotal.get("lookup") or {}
    triage = job.triage or {}
    triage_report = triage.get("report") or {}
    return FileJobOut(
        id=job.id,
        reused=reused,
        status=job.status,
        file_name=job.file_name,
        sha256=job.sha256,
        size=job.size,
        report=report,
        warnings=warnings,
        static=_static_summary(job.static_report or {}),
        virustotal={
            "requested": bool(virustotal.get("requested")),
            "state": virustotal.get("state"),
            "malicious": analysis.get("malicious"),
            "suspicious": analysis.get("suspicious"),
            "permalink": f"https://www.virustotal.com/gui/file/{job.sha256}",
        },
        triage={
            "requested": bool(triage.get("requested")),
            "state": triage.get("state"),
            "score": triage_report.get("score"),
            "family": triage_report.get("family") or [],
            "signatures": triage_report.get("signatures") or [],
            "permalink": triage_report.get("permalink"),
        },
        check_id=job.check_id,
    )
