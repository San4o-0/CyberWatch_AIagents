from __future__ import annotations

import os
import tempfile
import threading
from pathlib import Path
from typing import IO, Any

from fastapi import FastAPI, HTTPException, Request, status
from starlette.concurrency import run_in_threadpool

from analyzer import antivirus, static


def _env_int(name: str, default: int) -> int:
    try:
        return max(1, int(os.environ.get(name, str(default))))
    except ValueError:
        return default


# Parsing a hostile archive or PE can take up to ~200 MB of memory and a lot of CPU.
# One file at a time keeps parallel uploads from exhausting the container's limits.
MAX_CONCURRENCY = _env_int("ANALYZER_MAX_CONCURRENCY", 1)
_analysis_slots = threading.BoundedSemaphore(MAX_CONCURRENCY)

app = FastAPI(title="CyberWatch analyzer", docs_url=None, redoc_url=None, openapi_url=None)


def _open_temp() -> IO[bytes]:
    return tempfile.NamedTemporaryFile(prefix="sample-", suffix=".bin", delete=False)


def _discard(handle: IO[bytes]) -> None:
    handle.close()
    Path(handle.name).unlink(missing_ok=True)


def _too_large() -> HTTPException:
    return HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail="too large")


def _declared_too_large(declared: str | None) -> bool:
    if not declared:
        return False
    try:
        return int(declared) > static.MAX_INPUT_BYTES
    except ValueError:
        return False


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/analyze")
async def analyze(request: Request) -> dict[str, Any]:
    if _declared_too_large(request.headers.get("content-length")):
        raise _too_large()
    await run_in_threadpool(_analysis_slots.acquire)
    handle: IO[bytes] | None = None
    try:
        handle = await run_in_threadpool(_open_temp)
        size = 0
        async for chunk in request.stream():
            size += len(chunk)
            if size > static.MAX_INPUT_BYTES:
                raise _too_large()
            await run_in_threadpool(handle.write, chunk)
        await run_in_threadpool(handle.close)
        if size == 0:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="empty body")
        report = await run_in_threadpool(static.analyze_file, Path(handle.name))
        report["antivirus"] = await antivirus.scan_path(Path(handle.name))
        return report
    finally:
        try:
            if handle is not None:
                await run_in_threadpool(_discard, handle)
        finally:
            _analysis_slots.release()
