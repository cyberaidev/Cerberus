FROM python:3.11-slim AS base

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Install dependencies first for better layer caching.
COPY pyproject.toml README.md ./
COPY cerberus ./cerberus
COPY agent ./agent
COPY policies ./policies

RUN pip install --upgrade pip && pip install .

# Run as an unprivileged user. All runtime file access is read-only, and the
# service listens on 8080 (>1024), so no root capabilities are required.
RUN groupadd -r cerberus && useradd -r -g cerberus cerberus && chown -R cerberus:cerberus /app
USER cerberus

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
    CMD python -c "import httpx,sys; sys.exit(0 if httpx.get('http://localhost:8080/healthz').status_code==200 else 1)"

CMD ["uvicorn", "cerberus.main:app", "--host", "0.0.0.0", "--port", "8080"]
