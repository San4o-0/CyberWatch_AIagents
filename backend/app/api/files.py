from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, BackgroundTasks, File, Form, HTTPException, UploadFile, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.agent.collection import Collected, ToolCaller, finish_status, record_source
from app.agent.explanation import template_report
from app.analysis.files import file_name_signals, vt_file_signals
from app.analysis.risk_score import risk_score
from app.api.deps import CurrentUser, DbSession
from app.config import settings
from app.db.models import Check, Conversation, FileJob
from app.enums import CheckKind
from app.mcp_client.client import mcp_hub
from app.observability.logging import trace_id_var
from app.schemas.files import FileCheckRequest, FileCheckResponse, FileJobOut, FileOptions
from app.services.conversations import (
    ConversationNotFoundError,
    get_or_create_conversation,
    record_exchange,
    remember_check,
)
from app.services.file_jobs import (
    analyzer_available,
    build_report,
    create_job,
    find_reusable_job,
    job_out,
    needs_submission,
    quarantine_path,
    refresh_job,
    remove_file,
    save_upload,
    submit_in_background,
    upload_locks,
)
from app.services.rate_limit import check_file_quota

router = APIRouter(prefix="/files", tags=["files"])


def _display_name(file_name: str) -> str:
    cleaned = "".join(char for char in file_name if char.isprintable()).strip()
    return cleaned[:255] or "файл без назви"


async def _ensure_chat_access(
    session: DbSession, user_id: uuid.UUID, conversation_id: uuid.UUID | None
) -> None:
    """Reject another user's chat before any external lookup, upload or job is created."""
    if conversation_id is None:
        return
    conversation = await session.get(Conversation, conversation_id)
    if conversation is not None and conversation.user_id != user_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Розмову не знайдено")


async def _keep_in_chat(
    session: DbSession,
    user_id: uuid.UUID,
    conversation_id: uuid.UUID,
    check: Check | None,
    summary: str,
) -> None:
    """A file dropped into the chat: its check joins that chat, so «А чому?» can refer to it.
    The check is already saved when this runs, so a foreign chat id only costs the link."""
    try:
        conversation = await get_or_create_conversation(
            session, user_id, conversation_id, f"Файл {check.target_display if check else ''}"
        )
    except ConversationNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    if check is not None:
        check.conversation_id = conversation.id
        await session.flush()
        remember_check(session, conversation.id, check.id)
    record_exchange(
        session, conversation, f"Файл: {check.target_display if check else '?'}", summary
    )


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

    await _ensure_chat_access(session, user.id, payload.conversation_id)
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
    await session.flush()
    if payload.conversation_id is not None:
        await _keep_in_chat(session, user.id, payload.conversation_id, check, report.summary)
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
        analyzer=await analyzer_available(),
    )


@router.post("/analyze")
async def analyze_file(
    user: CurrentUser,
    session: DbSession,
    background: BackgroundTasks,
    file: Annotated[UploadFile, File()],
    send_virustotal: Annotated[bool, Form()] = False,
    conversation_id: Annotated[uuid.UUID | None, Form()] = None,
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
    await _ensure_chat_access(session, user.id, conversation_id)
    job_id = uuid.uuid4()
    path = quarantine_path(job_id)
    try:
        saved = await save_upload(file, path, settings.max_upload_mb * 1024 * 1024)
    except OSError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Тимчасове сховище файлів переповнене або недоступне. Спробуйте пізніше.",
        ) from exc
    if saved is None:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"Файл більший за {settings.max_upload_mb} МБ.",
        )
    digest, size = saved
    submit_later = False
    try:
        if size == 0:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="Файл порожній."
            )
        async with upload_locks.hold(user.id, digest):
            existing = await find_reusable_job(
                session,
                user.id,
                digest,
                send_virustotal=send_virustotal,
            )
            if existing is not None:
                job = await refresh_job(session, mcp_hub, existing)
                await _attach_job(session, user.id, conversation_id, job)
                return job_out(job, reused=True)
            job = await create_job(
                session,
                mcp_hub,
                user.id,
                job_id,
                file.filename or "file",
                path,
                digest,
                size,
                send_virustotal=send_virustotal,
            )
        await _attach_job(session, user.id, conversation_id, job)
        submit_later = needs_submission(job)
        if submit_later:
            factory = async_sessionmaker(session.bind, expire_on_commit=False)
            background.add_task(submit_in_background, job.id, path, factory, mcp_hub)
        return job_out(job)
    finally:
        if not submit_later:
            await asyncio.to_thread(remove_file, path)


async def _attach_job(
    session: DbSession,
    user_id: uuid.UUID,
    conversation_id: uuid.UUID | None,
    job: FileJob,
) -> None:
    if conversation_id is None:
        return
    check = await session.get(Check, job.check_id) if job.check_id else None
    report, _ = build_report(job)
    await _keep_in_chat(session, user_id, conversation_id, check, report.summary)
    await session.commit()


@router.get("/jobs/{job_id}")
async def get_file_job(job_id: uuid.UUID, user: CurrentUser, session: DbSession) -> FileJobOut:
    job = await session.get(FileJob, job_id)
    if job is None or job.user_id != user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Перевірку не знайдено")
    job = await refresh_job(session, mcp_hub, job)
    return job_out(job)
