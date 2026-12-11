FROM python:3.14.7-slim

COPY --from=ghcr.io/astral-sh/uv:0.12.14 /uv /uvx /bin/

ENV PYTHONDONTWRITEBYTECODE=1     PYTHONUNBUFFERED=1     UV_COMPILE_BYTECODE=1     UV_LINK_MODE=copy     UV_NO_CACHE=1     UV_PYTHON_DOWNLOADS=never     VIRTUAL_ENV=/app/.venv     PATH="/app/.venv/bin:$PATH"

RUN groupadd --system analyzer     && useradd --system --gid analyzer --no-create-home --shell /usr/sbin/nologin analyzer

WORKDIR /app

COPY pyproject.toml uv.lock .python-version ./
RUN uv sync --locked --no-dev

COPY analyzer ./analyzer

USER analyzer

EXPOSE 8100
STOPSIGNAL SIGTERM

CMD ["uvicorn", "analyzer.main:app", "--host", "0.0.0.0", "--port", "8100"]
