from __future__ import annotations

import uuid

from fastapi import APIRouter, HTTPException, status

from app.agent.collection import Collected, ToolCaller, finish_status, record_source
from app.agent.explanation import template_report
from app.analysis.files import file_name_signals, vt_file_signals
from app.analysis.risk_score import risk_score
from app.api.deps import CurrentUser, DbSession
from app.db.models import Check
from app.enums import CheckKind
from app.mcp_client.client import mcp_hub
from app.observability.logging import trace_id_var
from app.schemas.files import FileCheckRequest, FileCheckResponse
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
