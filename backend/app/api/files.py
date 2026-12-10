from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, File, Form, HTTPException, UploadFile, status
from sqlalchemy import func, select

from app.agent.collection import Collected, ToolCaller, finish_status, record_source
from app.agent.explanation import template_report
from app.analysis.files import file_name_signals, vt_file_signals
from app.analysis.risk_score import risk_score
from app.api.deps import CurrentUser, DbSession
from app.config import settings
from app.db.models import Check, FileJob
from app.enums import CheckKind
from app.mcp_client.client import mcp_hub
from app.observability.logging import trace_id_var
from app.schemas.files import FileCheckRequest, FileCheckResponse, FileJobOut, FileOptions
from app.services.file_jobs import analyzer_available, create_job, job_out, refresh_job
from app.services.rate_limit import check_file_quota

router = APIRouter(prefix="/files", tags=["files"])


def _display_name(file_name: str) -> str:
    cleaned = "".join(char for char in file_name if char.isprintable()).strip()
    return cleaned[:255] or "файл без назви"


@router.post("/check")
async def check_file(
    payload: FileCheckRequest,
    user: CurrentUser,
    session: DbSession,
) -> FileCheckResponse:
    if not await check_file_quota(session, user.id):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Перевищено ліміт перевірок файлів на годину.",
            headers={"Retry-After": "3600"},
        )

    sha256 = payload.sha256.lower()
    display = _display_name(payload.file_name)
    collected = Collected(kind=CheckKind.FILE, target_display=display, target_hash=sha256)
    collected.signals.extend(file_name_signals(payload.file_name, payload.magic))

    caller = ToolCaller(mcp_hub, session, max_calls=2)
    result = await caller.call("vt_file_report", {"sha256": sha256})
    data = record_source(
        result,
        label="VirusTotal",
        answered=collected.sources_answered,
        failed=collected.sources_failed,
        warnings=collected.warnings,
    )
    collected.signals.extend(vt_file_signals(data))
    collected.evidence["vt_file_report"] = data
    finish_status(collected)

    risk = risk_score(collected.signals, collected.sources_answered, collected.sources_failed)
    report = template_report(risk, kind=CheckKind.FILE, warnings=collected.warnings)
    check = Check(
        user_id=user.id,
        kind=CheckKind.FILE.value,
        target_display=display,
        target_hash=sha256,
        risk_level=risk.level.value,
        report=report.model_dump(mode="json"),
        sources=report.sources,
    )
    session.add(check)
    await session.commit()
    await session.refresh(check)

    trace_id = trace_id_var.get()
    if not trace_id or trace_id == "-":
        trace_id = uuid.uuid4().hex
    return FileCheckResponse(
        check_id=check.id,
        status=collected.status,
        target_display=display,
        sha256=sha256,
        report=report,
        warnings=collected.warnings,
        trace_id=trace_id,
    )


async def _configured(tool: str) -> bool:
    result = await mcp_hub.call(tool, {})
    return bool(result.ok and isinstance(result.data, dict) and result.data.get("configured"))


@router.get("/options")
async def file_options(user: CurrentUser) -> FileOptions:
    return FileOptions(
        max_upload_mb=settings.max_upload_mb,
        virustotal=await _configured("vt_configured"),
        triage=await _configured("triage_configured"),
        analyzer=await analyzer_available(),
    )


@router.post("/analyze")
async def analyze_file(
    user: CurrentUser,
    session: DbSession,
    file: Annotated[UploadFile, File()],
    send_virustotal: Annotated[bool, Form()] = False,
    send_triage: Annotated[bool, Form()] = False,
) -> FileJobOut:
    cutoff = datetime.now(UTC) - timedelta(hours=1)
    uploads = await session.scalar(
        select(func.count())
        .select_from(FileJob)
        .where(FileJob.user_id == user.id, FileJob.created_at >= cutoff)
    )
    if int(uploads or 0) >= settings.file_upload_limit_per_hour:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Перевищено ліміт завантажень файлів на годину.",
            headers={"Retry-After": "3600"},
        )
    limit = settings.max_upload_mb * 1024 * 1024
    data = await file.read(limit + 1)
    if len(data) > limit:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"Файл більший за {settings.max_upload_mb} МБ.",
        )
    if not data:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="Файл порожній."
        )
    job = await create_job(
        session,
        mcp_hub,
        user.id,
        file.filename or "file",
        data,
        send_virustotal=send_virustotal,
        send_triage=send_triage,
    )
    return job_out(job)


@router.get("/jobs/{job_id}")
async def get_file_job(job_id: uuid.UUID, user: CurrentUser, session: DbSession) -> FileJobOut:
    job = await session.get(FileJob, job_id)
    if job is None or job.user_id != user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Перевірку не знайдено")
    job = await refresh_job(session, mcp_hub, job)
    return job_out(job)
