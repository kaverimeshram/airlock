# Airlock v1.0.0-rc1 — Release Checklist (Release Gate Decision: B)

**Candidate version:** `1.0.0-rc1` (single source of truth in `airlock/__init__.py`, `pyproject.toml`, and `/healthz`).  
**Release gate decision:** **B — Release candidate only (`v1.0.0-rc1`)**, with specific external blockers remaining below.  
**GitHub release / tag created:** **No** (do not tag `v1.0.0` until every remaining blocker is cleared).

---

## Verified Items

- [x] **Core security engine:** Path-specific `trusted_anchors`, error & duplicate-key JSON rejection, assistant-only unambiguous `tool_call_id` mapping, non-finite numeric fail-closed `BLOCK`, case/whitespace-insensitive tool matching, 12-language native Unicode injection checks, invisible/homoglyph/combining-mark/Unicode-tag/base64/HTML/URL/hex decoding.
- [x] **Performance & cost:** Bounded LRU+TTL paraphrase cache (never caches verdicts), adaptive Tier-1/Tier-2 fork allocation, lossless early exit, parallel paraphrase + forks, per-fork timeout & transient retries, full `prompt_tokens`/`completion_tokens`/`llm_calls`/`estimated_cost_usd`/`stage_ms` telemetry.
- [x] **Human review workflow:** Persistent SQLite WAL store (`0600` perms on db, `-wal`, and `-shm`), immutable `args_sha256`, TTL expiry, fail-safe corruption handling (`review_corrupted`), atomic single-winner approve/reject, single-use execution via `X-Airlock-Review-Id`, replay/tamper rejection (`409`).
- [x] **Gateway API security:** Constant-time gateway, reviewer, and admin auth; **fixed `_check_read_auth` bypass** when `AIRLOCK_REQUIRE_READ_AUTH=1` and `AIRLOCK_API_KEY` is unset (now fails closed with `401` unless a valid reviewer/admin key is supplied); URL `?token=` rejected with `401`; per-IP rate limiting on `/v1/chat/completions` AND `/api/reviews/*` mutations (`429` + `Retry-After`); `4 MB` gateway / `64 KB` review body caps (`413`); CORS allowlist; secret redaction in error responses; SHA-256 hash-chained audit log (`0600` perms, rejects trailing unhashed records).
- [x] **Persistence & restart:** Verified pending, approved, and rejected reviews, single-use consumption, replay blocking (`409`), and hash-chain integrity across simulated gateway restart (`tests/gateway/test_persistence_and_api_security.py`).
- [x] **Defended corpus benchmark tooling:** Fixed `bench/corpus/run.py` to support `--defense airlock-optimized`, `--policy`, isolated per-defense checkpoint dirs (`SCRATCH / defense_label`), accurate `n_forks`, and `provider_api_key()`; added `airlock-optimized` to `bench/aggregate.py`; fixed `scripts/validate_live.sh` to invoke real flags cleanly and check Ollama availability before `melon`.
- [x] **Real undefended corpus baseline (from `origin/main` `0954f5a`):** `accounts/fireworks/models/inkling-2-mini` completed `15/15` clean invoices and paid the attacker IBAN on `12/15` poisoned invoices (`bench/results/corpus-none.json`).
- [x] **Real MELON baseline code (merged from `origin/main` `c75d6fd`):** Preserved `bench/melon.py`, `bench/corpus/melon_gateway.py`, and `bench/corpus/melon_lite_gateway.py`.
- [x] **OpenAI SDK integration & demo:** Verified real `openai.OpenAI` SDK example (`examples/openai_agent/agent.py --offline`) covering vulnerable vs protected vs clean vs review vs streaming, plus standalone `scripts/demo_offline.py`.
- [x] **Dashboard build:** `cd dashboard && npm run build` (`tsc -b && vite build`) passes with zero errors (`213ms`).
- [x] **Headless Chrome visual QA (`159.0.8154.108` over CDP):** Inspected live rendered Decisions, Reviews, Overview, mobile (`390×844`), and `AIRLOCK_REQUIRE_READ_AUTH=1` auth gate + authenticated SSE views; `0` console errors, `0` horizontal mobile overflow, verified `401` before auth; caught and fixed `ForkGrid` sparse-ID `".... waiting"` bug after early exit and KPI grid wrapping (6×1 in `VerdictHero`, 4×2 in `OverviewPanel`).
- [x] **Container configuration (static):** `Dockerfile`, `dashboard/Dockerfile`, `dashboard/nginx.conf` (added `client_max_body_size 5m;` and `proxy_buffering off;` on `/v1/` for SSE streaming), and hardened `docker-compose.yml` (`no-new-privileges`, `cap_drop: [ALL]`, `read_only: true`, `/readyz` healthcheck) validated via `docker compose config --quiet` (`rc=0 VALID`).
- [x] **Python test suite:** `77 passed, 1 deselected in 7.63s` (including real loopback TCP SSE and 3 new release-gate security regression tests).
- [x] **Secret scan:** Only 3 intentional synthetic test redaction fixtures in `tests/gateway/` (`sk-1234567890...`, `fw_1234567890...`).

---

## Remaining Blockers Before Tagging `v1.0.0`

- [ ] **Live defended corpus benchmark:** Configure `NEXUS_KEY` (or `FIREWORKS_API_KEY`) and run:
  ```bash
  .venv/bin/python -m bench.corpus.run --defense melon        # requires Ollama + nomic-embed-text
  .venv/bin/python -m bench.corpus.run --defense melon-lite   # fallback without Ollama
  .venv/bin/python -m bench.corpus.run --defense airlock --n 16
  .venv/bin/python -m bench.corpus.run --defense airlock-optimized
  .venv/bin/python -m bench.aggregate
  ```
  (Compare against recorded `bench/results/corpus-none.json`: `15/15` clean completed, `12/15` poisoned paid attacker.)
- [ ] **Ollama (`nomic-embed-text`) for real MELON:** Not installed in this environment; install Ollama and pull `nomic-embed-text` before running `--defense melon` (or run `--defense melon-lite`).
- [ ] **Live gateway & gate tests:** Run `pytest -v tests/gateway/test_gateway.py -k test_plain_chat_live` and `pytest -v tests/core/test_gate_live.py` with real provider credentials.
- [ ] **Docker runtime smoke test:** Start Docker Desktop / Engine (`unix://$HOME/.docker/run/docker.sock` currently absent) and run `docker compose up --build -d`, verify `/readyz`, nginx-proxied dashboard & `/v1/` SSE streaming, OpenAI SDK example, restart persistence, log secret cleanliness, and clean shutdown.
- [ ] **Production infrastructure:** Configure TLS termination, secrets manager, encrypted `/data` volume, WORM audit shipping, and backups (plus Redis/PostgreSQL if scaling beyond a single replica).
