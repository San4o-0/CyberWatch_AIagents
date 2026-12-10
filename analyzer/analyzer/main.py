from __future__ import annotations

from typing import Any

from fastapi import FastAPI, HTTPException, Request, status
from starlette.concurrency import run_in_threadpool

from analyzer.static import MAX_INPUT_BYTES, analyze_bytes

app = FastAPI(title="CyberWatch analyzer", docs_url=None, redoc_url=None, openapi_url=None)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/analyze")
async def analyze(request: Request) -> dict[str, Any]:
    declared = request.headers.get("content-length")
    if declared and int(declared) > MAX_INPUT_BYTES:
        raise HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail="too large")
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > MAX_INPUT_BYTES:
            raise HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail="too large")
    if not body:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="empty body")
    return await run_in_threadpool(analyze_bytes, bytes(body))
