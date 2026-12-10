from __future__ import annotations

import tempfile
from pathlib import Path
from typing import IO, Any

from fastapi import FastAPI, HTTPException, Request, status
from starlette.concurrency import run_in_threadpool

from analyzer import static

app = FastAPI(title="CyberWatch analyzer", docs_url=None, redoc_url=None, openapi_url=None)


def _open_temp() -> IO[bytes]:
    return tempfile.NamedTemporaryFile(prefix="sample-", suffix=".bin", delete=False)


def _discard(handle: IO[bytes]) -> None:
    handle.close()
    Path(handle.name).unlink(missing_ok=True)


def _too_large() -> HTTPException:
    return HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail="too large")


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/analyze")
async def analyze(request: Request) -> dict[str, Any]:
    declared = request.headers.get("content-length")
    if declared and int(declared) > static.MAX_INPUT_BYTES:
        raise _too_large()
    handle = await run_in_threadpool(_open_temp)
    try:
        size = 0
        async for chunk in request.stream():
            size += len(chunk)
            if size > static.MAX_INPUT_BYTES:
                raise _too_large()
            await run_in_threadpool(handle.write, chunk)
        await run_in_threadpool(handle.close)
        if size == 0:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="empty body")
        return await run_in_threadpool(static.analyze_file, Path(handle.name))
    finally:
        await run_in_threadpool(_discard, handle)
