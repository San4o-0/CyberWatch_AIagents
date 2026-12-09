FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN groupadd --system cyberwatch \
    && useradd --system --gid cyberwatch --create-home --shell /usr/sbin/nologin cyberwatch

WORKDIR /app

COPY requirements.lock ./
RUN pip install -r requirements.lock

COPY pyproject.toml ./
COPY app ./app
COPY mcp_servers ./mcp_servers
RUN pip install --no-deps .

COPY alembic.ini ./
COPY migrations ./migrations
RUN chown -R cyberwatch:cyberwatch /app

USER cyberwatch

EXPOSE 8000
STOPSIGNAL SIGTERM

CMD ["sh", "-c", "alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port 8000 --proxy-headers --forwarded-allow-ips '*'"]
