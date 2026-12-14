# Airlock Deployment Guide

This guide covers safe production deployment, operational requirements, and current single-instance limitations.

---

## 1. Required Production Environment Variables

Never leave authentication disabled in a shared or internet-accessible environment:

```bash
# Upstream LLM provider key (use a secret manager / Vault / KMS in production)
NEXUS_KEY=...                       # or FIREWORKS_API_KEY / OPENAI_API_KEY / AIRLOCK_PROVIDER_KEY
AIRLOCK_UPSTREAM=https://api.fireworks.ai/inference/v1

# Policy & persistent storage
AIRLOCK_POLICY=/app/policy-optimized.yaml
AIRLOCK_AUDIT=/data/audit.jsonl
AIRLOCK_REVIEW_DB=/data/reviews.sqlite3
AIRLOCK_REVIEW_TTL_S=3600

# Mandatory auth & RBAC
AIRLOCK_API_KEY=<strong-random-32+byte-secret>
AIRLOCK_REVIEWER_KEYS=alice:<secret-a>,bob:<secret-b>
AIRLOCK_ADMIN_KEY=<strong-random-admin-secret>
AIRLOCK_REQUIRE_READ_AUTH=1
AIRLOCK_ALLOW_INSECURE_REVIEW=0

# Strict CORS (never leave * in production)
AIRLOCK_CORS_ORIGINS=https://airlock.internal.example

# Limits
AIRLOCK_RATE_LIMIT_RPM=120
AIRLOCK_MAX_BODY_BYTES=4194304
AIRLOCK_MAX_SSE_CLIENTS=100
```

> **Note on `AIRLOCK_REQUIRE_READ_AUTH=1`:** The dashboard uses header-authenticated `fetch()` streaming (not `EventSource`) so tokens are never placed in URL query strings. Query-parameter tokens (`?token=...`) are intentionally ignored by the gateway.

---

## 2. TLS Termination & Network Placement

- Terminate TLS at a reverse proxy or ingress controller (Caddy, nginx, Envoy, AWS ALB, Cloud Load Balancer) with TLS 1.2+.
- Add `Strict-Transport-Security` at the TLS terminator.
- Never expose port `8787` directly to the public internet; route traffic through the TLS proxy or `airlock-dashboard` nginx container (which disables buffering on `/api/stream` for SSE).
- When running behind a trusted reverse proxy, configure proxy IP forwarding carefully before relying on per-IP rate limiting (currently keyed on `request.client.host` to prevent spoofed headers).

---

## 3. Data Persistence, Protection & Audit Integrity

- `audit.jsonl` (hash-chained append-only JSONL) and `reviews.sqlite3` (WAL-mode SQLite review store) contain sensitive tool arguments (IBANs, emails, paths) and untrusted source text.
- Store `/data` on an **encrypted persistent volume** with strict permissions (`chmod 0700 /data`, `0600` on files).
- Back up `reviews.sqlite3` using SQLite's online backup API (`.backup`) rather than raw copy during writes.
- Verify audit integrity periodically via `GET /api/audit/verify` and ship `audit.jsonl` continuously to immutable WORM storage (e.g., S3 Object Lock, GCS Bucket Lock, or SIEM).

---

## 4. Health Checks & Graceful Shutdown

- **Liveness probe:** `GET /healthz` (always `200` when the process is responsive; reports config flags without leaking secrets).
- **Readiness probe:** `GET /readyz` (`200` only when the policy loaded cleanly, the audit directory is writable, and the SQLite review DB responds; `503` otherwise).
- **Graceful shutdown:** `Dockerfile` runs uvicorn with `--timeout-graceful-shutdown 30` so in-flight HTTP and counterfactual checks drain before closing shared HTTP/OpenAI clients.

---

## 5. Multi-Instance Scaling Limitations (Important)

Airlock is currently **single-instance safe**:
- **Rate limiter (`SlidingWindowRateLimiter`):** in-memory per process. Multiple replicas will multiply the effective rate limit unless moved to Redis/edge gateway.
- **Paraphrase cache (`ParaphraseCache`):** in-memory per process. Multiple replicas work safely (verdicts are never cached) but will have lower cache hit rates without a shared Redis cache.
- **SSE hub (`_Hub`):** in-memory per process. A reviewer connected to replica A will not see live events emitted by replica B without Redis Pub/Sub or sticky sessions.
- **Review store (`ReviewStore`):** SQLite WAL is safe for concurrent threads on a single host, **not** across NFS/network filesystems or multiple nodes. Multi-replica deployments must migrate `ReviewStore` to PostgreSQL (or a single-writer service).

---

## 6. Secrets Management

- Never bake `.env` or API keys into Docker images or commit them to version control.
- Inject secrets at runtime via Docker secrets, Kubernetes Secrets / External Secrets Operator, AWS Secrets Manager, or GCP Secret Manager.
- Rotate `AIRLOCK_API_KEY` and `AIRLOCK_REVIEWER_KEYS` independently per reviewer.

---

## 7. Running with Docker Compose

```bash
cp .env.example .env
# Populate NEXUS_KEY, AIRLOCK_API_KEY, AIRLOCK_REVIEWER_KEYS, AIRLOCK_ADMIN_KEY, AIRLOCK_CORS_ORIGINS
docker compose up --build -d
docker compose ps
curl -sf http://127.0.0.1:8080/readyz
```
