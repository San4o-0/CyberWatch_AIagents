import logging
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response

from app.api import actions, auth, chat, checks, system
from app.config import settings
from app.mcp_client.client import mcp_hub
from app.observability import metrics
from app.observability.logging import setup_logging, trace_id_var

logger = logging.getLogger("cyberwatch.api")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    setup_logging()
    app.state.mcp_hub = mcp_hub
    await mcp_hub.start()
    try:
        yield
    finally:
        await mcp_hub.stop()


app = FastAPI(title=settings.app_name, version=settings.app_version, lifespan=lifespan)


@app.middleware("http")
async def request_context(
    request: Request,
    call_next: Callable[[Request], Awaitable[Response]],
) -> Response:
    trace_id = request.headers.get("X-Trace-Id") or uuid.uuid4().hex
    token = trace_id_var.set(trace_id)
    started = time.perf_counter()
    status_code = 500
    try:
        response = await call_next(request)
        status_code = response.status_code
        response.headers["X-Trace-Id"] = trace_id
        return response
    except Exception:
        logger.exception("Unhandled request error")
        raise
    finally:
        duration_ms = (time.perf_counter() - started) * 1000
        metrics.record_request(status_code, duration_ms)
        logger.info(
            "request",
            extra={
                "extra_fields": {
                    "method": request.method,
                    "path": request.url.path,
                    "status": status_code,
                    "duration_ms": round(duration_ms, 2),
                }
            },
        )
        trace_id_var.reset(token)


app.include_router(auth.router)
app.include_router(chat.router)
app.include_router(actions.router)
app.include_router(checks.router)
app.include_router(system.router)
