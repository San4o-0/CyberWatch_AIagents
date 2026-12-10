FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN groupadd --system analyzer \
    && useradd --system --gid analyzer --no-create-home --shell /usr/sbin/nologin analyzer

WORKDIR /app

COPY requirements.lock ./
RUN pip install -r requirements.lock

COPY analyzer ./analyzer

USER analyzer

EXPOSE 8100
STOPSIGNAL SIGTERM

CMD ["uvicorn", "analyzer.main:app", "--host", "0.0.0.0", "--port", "8100"]
