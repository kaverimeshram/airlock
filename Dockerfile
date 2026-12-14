FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Create unprivileged runtime user and writable data directory.
RUN addgroup --system airlock && adduser --system --ingroup airlock airlock \
    && mkdir -p /data && chown airlock:airlock /data

COPY pyproject.toml uv.lock ./
COPY airlock ./airlock
COPY policy.yaml policy-optimized.yaml ./

RUN pip install --upgrade pip && pip install .

USER airlock

EXPOSE 8787

ENV AIRLOCK_POLICY=/app/policy-optimized.yaml \
    AIRLOCK_AUDIT=/data/audit.jsonl \
    AIRLOCK_REVIEW_DB=/data/reviews.sqlite3

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/readyz', timeout=3)"

# Single worker: rate limiter and paraphrase cache are in-process today.
# See docs/DEPLOYMENT.md before scaling to multiple replicas.
CMD ["uvicorn", "airlock.gateway.app:app", "--host", "0.0.0.0", "--port", "8787", "--timeout-graceful-shutdown", "30"]
