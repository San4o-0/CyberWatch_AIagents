FROM python:3.14.7-slim

COPY --from=ghcr.io/astral-sh/uv:0.12.14 /uv /uvx /bin/

ENV PYTHONDONTWRITEBYTECODE=1     PYTHONUNBUFFERED=1     UV_COMPILE_BYTECODE=1     UV_LINK_MODE=copy     UV_NO_CACHE=1     UV_PYTHON_DOWNLOADS=never     VIRTUAL_ENV=/app/.venv     PATH="/app/.venv/bin:$PATH"

RUN groupadd --system cyberwatch     && useradd --system --gid cyberwatch --create-home --shell /usr/sbin/nologin cyberwatch     && mkdir -p /ledger     && chown cyberwatch:cyberwatch /ledger

WORKDIR /app

# Dependencies first (cached layer), exactly as pinned in uv.lock.
COPY pyproject.toml uv.lock .python-version ./
RUN uv sync --locked --no-dev --no-install-project

COPY app ./app
COPY mcp_servers ./mcp_servers
RUN uv sync --locked --no-dev --no-editable

COPY alembic.ini ./
COPY migrations ./migrations
RUN chown -R cyberwatch:cyberwatch /app

USER cyberwatch

EXPOSE 8000
STOPSIGNAL SIGTERM

CMD ["sh", "-c", "alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port 8000 --proxy-headers --forwarded-allow-ips '*'"]
