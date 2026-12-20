# Airlock v1.0.0-rc1 — Deployment Validation Report

**Date:** 2026-12-20 (v1.0 release-gate pass)  
**Version:** `1.0.0-rc1` (`airlock/__init__.py`)  
**Decision:** **B — Release candidate only** (external live-LLM, Ollama/MELON, and Docker-daemon blockers remain)

---

## 1. Docker & Compose Validation

| Check | Result | Details |
| --- | --- | --- |
| `docker version` | CLI `29.5.3`, **Daemon NOT running** | `unix://$HOME/.docker/run/docker.sock: no such file or directory` |
| `docker compose version` | `v5.1.4` | Available |
| Static Compose schema check (`docker compose config --quiet` with resolved `.env.example`) | **`rc=0 VALID`** | Verified hardened `security_opt`, `cap_drop`, `read_only`, `tmpfs`, volumes, networks, healthcheck |
| Live container startup / restart test | **Blocked (external)** | Cannot start containers until Docker Desktop / Engine daemon is running |

**Hardening applied in this pass:**
- [docker-compose.yml](docker-compose.yml): Added `security_opt: ["no-new-privileges:true"]`, `cap_drop: ["ALL"]`, `read_only: true`, and `tmpfs: ["/tmp"]` on `airlock-gateway` (while keeping `/data` writable via named volume `airlock_data`).
- [dashboard/nginx.conf](dashboard/nginx.conf): Added `proxy_set_header Connection "";` on `location = /api/stream`, added `client_max_body_size 5m;` (above the gateway's `4 MiB` JSON limit so oversized requests return JSON `413` instead of nginx HTML `413`), and disabled proxy buffering (`proxy_buffering off; proxy_cache off;`) on `location /v1/` for OpenAI SSE streaming.

---

## 2. Persistence, Permissions & Recovery Validation

Verified via [tests/gateway/test_persistence_and_api_security.py](tests/gateway/test_persistence_and_api_security.py):
- **Cross-restart survival:** Created `pending`, `approved`, and `rejected` reviews in gateway instance 1, created a fresh gateway instance 2 over the same `audit.jsonl` + `reviews.sqlite3` files → all 3 statuses survived intact.
- **One-shot enforcement across restart:** Approved review executed once after restart (`200`), replay returned `409`; rejected review remained blocked (`409`).
- **Audit integrity across restart:** `GET /api/audit/verify` returned `{"valid": true, "checked": >= 6}`.
- **File permissions hardening (fixed in this pass):** Both `AuditLog` (`audit.jsonl`) and `ReviewStore` (`reviews.sqlite3`) now enforce `0600` (owner read/write only), preventing world-readable exposure of IBANs/emails/prompts on multi-user hosts.
- **Corruption handling (fixed in this pass):** Corrupted `args_json` or `tool_call_json` in SQLite now raises `ReviewError(500, ..., "review_corrupted")` instead of unhandled `JSONDecodeError`.

**Single-instance vs multi-instance storage assessment:**
- **Single-instance deployment:** Current SQLite WAL + append-only JSONL architecture is **appropriate, simple, and safe** for concurrent threads on a single host with a local encrypted volume. (No unnecessary Redis/PostgreSQL added.)
- **Multi-replica deployment (future):** Requires PostgreSQL (or single-writer service) for `ReviewStore`, Redis for shared `SlidingWindowRateLimiter` + `ParaphraseCache` + SSE Pub/Sub fan-out, and centralized immutable log shipping for `audit.jsonl`.

---

## 3. API Security Matrix Results

Verified in [tests/gateway/test_persistence_and_api_security.py](tests/gateway/test_persistence_and_api_security.py) and [tests/gateway/test_audit_findings.py](tests/gateway/test_audit_findings.py):

| Control | Test Result |
| --- | --- |
| Missing / invalid `AIRLOCK_API_KEY` on `/v1/chat/completions` | `401` |
| Read auth enforced on `/api/decisions`, `/api/stats`, `/api/audit`, `/api/audit/verify`, `/api/reviews`, `/api/policy`, `/api/stream` | `401` (missing & bad token) |
| URL query-string token (`?token=...`) on `/api/stream` | `401` (rejected) |
| Gateway key attempting review mutation (`/approve`) | `401` (RBAC separation enforced) |
| Admin key with `X-Airlock-Reviewer-Id` on `/approve` | Auth passed (`404` on unknown ID) |
| Reviewer auth unconfigured (default) | `503` (fail-closed) |
| Strict CORS allowlist | Echoes allowed origin; omits disallowed origin |
| Rate limiting + rotating `X-Airlock-Key` bypass | `429` + `Retry-After` (peer-IP keyed) |
| Oversized bodies (`>4 MB` gateway / `>64 KB` review) | `413` |
| Malformed JSON / non-object JSON / `text/plain` body | `400` |
| Malformed LLM tool args / `NaN` numeric args | Fail-closed `BLOCK` |
| Duplicate JSON key smuggling in trusted tool response | Not anchored; treated as untrusted |
| Replay / argument tampering on approved review | `409` (audited) |
| Upstream error containing `sk-...` / `Bearer ...` | Redacted with `[REDACTED]` |

---

## 4. Integration, Browser QA & Remaining Blockers

- **OpenAI SDK example (`examples/openai_agent/agent.py`):** Verified end to end via `examples/openai_agent/agent.py --offline` and `test_openai_sdk_example_end_to_end` (`ALLOW`, `BLOCK`, `REVIEW` → approve → 1× exec → replay `409`, streaming `stream=True`).
- **Python suite:** `77 passed, 1 deselected in 7.63s` (`test_plain_chat_live` requires `NEXUS_KEY`).
- **Dashboard build:** `tsc -b && vite build` passed (`213ms`).
- **Headless Google Chrome visual QA (`159.0.8154.108` via CDP):** Verified built dashboard against live gateway in both open and `AIRLOCK_REQUIRE_READ_AUTH=1` modes across Decisions, Reviews, Overview, and mobile (`390×844`). Zero console errors, zero horizontal mobile overflow, verified `401` on `/api/decisions`, `/api/stats`, `/api/stream` prior to login, verified `fetch()` + `ReadableStream` SSE (`stream live`). Caught and fixed sparse fork-ID rendering in `ForkGrid.tsx` and orphan KPI wrapping in `styles.css`. (Not yet run through Docker/nginx or against a live LLM.)
- **Backup & Restore:** Back up `/data/audit.jsonl` (copy + verify via `/api/audit/verify`) and `/data/reviews.sqlite3` via `sqlite3 /data/reviews.sqlite3 ".backup /backup/reviews.sqlite3"`. Restore onto `0700` dir with `0600` file perms before restarting gateway.
