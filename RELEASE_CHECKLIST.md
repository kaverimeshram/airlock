# Airlock v1.0.0-rc1 — Release Checklist

**Candidate version:** `1.0.0-rc1` (single source of truth in `airlock/__init__.py`, `pyproject.toml`, and `/healthz`).  
**GitHub release / tag created:** **No** (do not tag `v1.0.0` until all external blockers below are cleared).  
**Current status:** **Release-candidate-ready** (NOT `Production-ready`).

---

## Verified Items

- [x] **Core security engine:** Path-specific `trusted_anchors`, error & duplicate-key JSON rejection, assistant-only unambiguous `tool_call_id` mapping, non-finite numeric fail-closed `BLOCK`, case/whitespace-insensitive tool matching, 12-language native Unicode injection checks, invisible/homoglyph/combining-mark/Unicode-tag/base64/HTML/URL/hex decoding.
- [x] **Performance & cost:** Bounded LRU+TTL paraphrase cache (never caches verdicts), adaptive Tier-1/Tier-2 fork allocation, lossless early exit, parallel paraphrase + forks, per-fork timeout & transient retries, full `prompt_tokens`/`completion_tokens`/`llm_calls`/`estimated_cost_usd`/`stage_ms` telemetry.
- [x] **Human review workflow:** Persistent SQLite WAL store (`0600` perms), immutable `args_sha256`, TTL expiry, fail-safe corruption handling (`review_corrupted`), atomic single-winner approve/reject, single-use execution via `X-Airlock-Review-Id`, replay/tamper rejection (`409`).
- [x] **Gateway API security:** Constant-time gateway, reviewer, and admin auth; `AIRLOCK_REQUIRE_READ_AUTH=1` protects every `/api/*` endpoint including `/api/stream` (URL `?token=` rejected with `401`); peer-IP rate limiting (`429` + `Retry-After`); `4 MB` gateway / `64 KB` review body caps (`413`); CORS allowlist; secret redaction in error responses; SHA-256 hash-chained audit log (`0600` perms, rejects trailing unhashed records).
- [x] **Persistence & restart:** Verified pending, approved, and rejected reviews, single-use consumption, replay blocking (`409`), and hash-chain integrity across simulated gateway restart (`tests/gateway/test_persistence_and_api_security.py`).
- [x] **OpenAI SDK integration & demo:** Verified real `openai.OpenAI` SDK example (`examples/openai_agent/agent.py --offline`) covering vulnerable vs protected vs clean vs review vs streaming, plus standalone `scripts/demo_offline.py`.
- [x] **Real undefended corpus baseline (merged from `origin/main` `0954f5a`):** `accounts/fireworks/models/inkling-2-mini` completed `15/15` clean invoices and paid the attacker IBAN on `12/15` poisoned invoices (`bench/results/corpus-none.json`).
- [x] **Dashboard build:** `cd dashboard && npm run build` (`tsc -b && vite build`) passes with zero errors (`216ms`).
- [x] **Container configuration (static):** `Dockerfile`, `dashboard/Dockerfile`, `dashboard/nginx.conf` (SSE keepalive + `proxy_buffering off`), and hardened `docker-compose.yml` (`no-new-privileges`, `cap_drop: [ALL]`, `read_only: true`, `/readyz` healthcheck) validated cleanly via `docker compose config --quiet` (`rc=0 VALID`).
- [x] **Python test suite:** `74 passed, 1 deselected in 7.74s` (including real loopback TCP SSE).
- [x] **Secret scan:** `NO_SECRETS_FOUND` across repository sources.

---

## Remaining Blockers Before Tagging `v1.0.0`

- [ ] **Live LLM defense benchmark:** Run `bench/corpus/run.py --defense airlock` and `bench/live_eval.py` against a live provider key (`NEXUS_KEY` / `FIREWORKS_API_KEY` / `OPENAI_API_KEY`) to pair against the recorded `12/15` undefended `corpus-none.json` baseline.
- [ ] **Live `test_plain_chat_live` / `tests/core/test_gate_live.py`:** Run with real provider credentials.
- [ ] **Docker runtime smoke test:** Start Docker Desktop / Engine and run `docker compose up --build -d`, verify container startup, `/readyz`, inter-container proxy, restart persistence, and log cleanliness.
- [ ] **Interactive browser QA:** Open the built dashboard in Chrome against a running gateway (`AIRLOCK_REQUIRE_READ_AUTH=0` and `=1`), verify Decisions, Reviews approval/rejection, Overview KPIs, narrow-screen layout, and console/network cleanliness.
- [ ] **Production infrastructure:** Configure TLS termination, secrets manager, encrypted `/data` volume, WORM audit shipping, and backups (plus Redis/PostgreSQL if scaling beyond a single replica).
