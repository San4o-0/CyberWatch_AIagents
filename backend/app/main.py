import logging
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

from app.api import (
    actions,
    audit,
    auth,
    breach,
    chat,
    checks,
    engagement,
    files,
    lab,
    oauth,
    system,
    username,
)
from app.config import production_problems, settings
from app.db.session import DB_ERRORS
from app.mcp_client.client import mcp_hub
from app.observability import metrics
from app.observability.logging import setup_logging, trace_id_var

logger = logging.getLogger("cyberwatch.api")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    setup_logging()
    problems = production_problems(settings)
    if problems:
        raise RuntimeError("Небезпечна конфігурація для production: " + "; ".join(problems))
    app.state.mcp_hub = mcp_hub
    await mcp_hub.start()
    try:
        yield
    finally:
        await mcp_hub.stop()


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    lifespan=lifespan,
    docs_url=None if settings.is_production else "/docs",
    redoc_url=None if settings.is_production else "/redoc",
    openapi_url=None if settings.is_production else "/openapi.json",
)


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


async def database_unavailable(request: Request, exc: Exception) -> Response:
    logger.warning("Database unavailable: %s", type(exc).__name__)
    return JSONResponse(
        status_code=503,
        content={"detail": "База даних тимчасово недоступна. Спробуйте трохи пізніше."},
    )


for _error in DB_ERRORS:
    app.add_exception_handler(_error, database_unavailable)

app.include_router(auth.router)
app.include_router(oauth.router)
app.include_router(chat.router)
app.include_router(actions.router)
app.include_router(checks.router)
app.include_router(breach.router)
app.include_router(username.router)
app.include_router(files.router)
app.include_router(audit.router)
app.include_router(lab.router)
app.include_router(engagement.router)
app.include_router(system.router)
