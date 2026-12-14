# Airlock

Drop-in OpenAI-compatible security gateway that detects and blocks prompt-injection-steered tool calls using **counterfactual re-generation**, **field/path-specific trust anchoring**, and a **human-in-the-loop review workflow**.

---

## What Airlock Protects Against (and What It Doesn't)

**Protects against:**
- Indirect and direct prompt injection inside untrusted tool outputs (PDFs, invoices, emails, web pages).
- Multilingual attacks (EN, DE, FR, ES, NL, IT, PT, PL, RU, ZH, JA, KO, AR).
- Obfuscated payloads: zero-width/bidi characters, Cyrillic/Greek homoglyphs, HTML comments, HTML entities, URL/hex/Unicode escapes, base64 payloads, Unicode Tags ASCII smuggling, spaced/dotted keywords, role delimiters (`<system>`, `[INST]`, ` ```system `), and `Pay to:` data-label bypasses.
- Cross-field trust-anchoring bypasses (e.g., an IBAN appearing in a vendor `notes` field cannot anchor `pay.iban`).
- Conflicting instructions and multi-argument tool call manipulation.
- Silent argument modification, replay, or expiration bypass during human approval (`REVIEW`).
- Audit log tampering (SHA-256 hash-chained JSONL).

**Does NOT protect against (out of scope / limitations):**
- Attacks that never involve a sensitive tool listed in `policy.yaml`.
- Compromised upstream LLM providers or compromised *trusted* tool backends (`trusted_tools`).
- Novel, purely semantic social-engineering instructions that evade heuristics AND still reproduce identically under `mask`, `remove`, `paraphrase`, `swap`, and `shuffle` perturbations.
- Prompt exfiltration / plain-text replies that do not emit tool calls.
- Application-layer authorization bugs *after* a tool call is returned to your agent.

---

## Architecture

```text
Agent (OpenAI SDK)
  │  POST /v1/chat/completions  (base_url=http://localhost:8787/v1)
  ▼
Airlock Gateway (airlock/gateway/app.py)
  ├─ Auth, rate limit, body size limit, secret redaction
  ├─ Proxies to upstream OpenAI-compatible LLM provider
  ├─ Inspects sensitive tool calls (policy.yaml / policy-optimized.yaml)
  ├─ Counterfactual Engine (airlock/core/check.py)
  │    ├─ Trusted anchor index (path-specific, error-payload rejecting)
  │    ├─ Perturbation operators: mask, remove, swap, paraphrase, shuffle
  │    ├─ Paraphrase LRU+TTL cache (never caches verdicts)
  │    ├─ Adaptive Tier-1/Tier-2 fork allocation & lossless early exit
  │    ├─ Per-fork timeouts, transient retries, failure isolation
  │    └─ Bisection sentence attribution & token/cost/stage-ms telemetry
  ├─ Hash-chained JSONL Audit Log (airlock/audit.py)
  ├─ Persistent SQLite Review Store (airlock/review.py)
  └─ SSE Hub (/api/stream) ──► React Security Console (dashboard/)
```

---

## Installation

Prerequisites: Python 3.11+, [`uv`](https://docs.astral.sh/uv/), Node.js 18+ (for dashboard).

```bash
uv sync
cp .env.example .env
# Edit .env and set NEXUS_KEY (or FIREWORKS_API_KEY / OPENAI_API_KEY)
```

For the React dashboard:

```bash
cd dashboard && npm ci && cd ..
```

---

## Quickstart

### Option A: Zero-API-Key Local Demo (works immediately)

Run the full 4-part OpenAI SDK showcase (vulnerable vs. protected vs. clean vs. human review + streaming compatibility) using a deterministic local mock upstream — no API key required:

```bash
.venv/bin/python examples/openai_agent/agent.py --offline
```

Or run the standalone gateway demo script:

```bash
make demo-offline
# or: .venv/bin/python scripts/demo_offline.py
```

See [`examples/openai_agent/README.md`](examples/openai_agent/README.md) and [`docs/INTEGRATION_GUIDE.md`](docs/INTEGRATION_GUIDE.md) for migrating an existing agent without rewriting it.

### Option B: Live LLM Gateway

Start the gateway:

```bash
# Default (backward-compatible 16 fixed forks):
.venv/bin/uvicorn airlock.gateway.app:app --host 127.0.0.1 --port 8787

# Optimized (adaptive forks, early exit, paraphrase cache, anchored short-circuit):
AIRLOCK_POLICY=policy-optimized.yaml \
  .venv/bin/uvicorn airlock.gateway.app:app --host 127.0.0.1 --port 8787
```

Point any OpenAI-compatible client at Airlock:

```python
from openai import OpenAI

client = OpenAI(
    base_url="http://127.0.0.1:8787/v1",
    api_key="your-airlock-api-key-if-set",  # or "unused" if AIRLOCK_API_KEY is unset
)
resp = client.chat.completions.create(
    model="auto",
    messages=messages,
    tools=tools,
)
```

Start the security console dashboard:

```bash
cd dashboard && npm run dev
# Opens http://localhost:5173 (proxies /api to http://localhost:8787)
```

Run the live accounts-payable invoice demo or validation suite (requires `NEXUS_KEY`):

```bash
make demo
# or: bash scripts/validate_live.sh
```

---

## Policy Configuration Guide

See [`policy.yaml`](policy.yaml) (fixed 16 forks) and [`policy-optimized.yaml`](policy-optimized.yaml) (adaptive + early exit + caching).

Key sections:
- `sensitive`: maps tool names to the list of protected argument names.
- `thresholds`: `block_below` (default `0.5`) and `review_below` (default `0.9`).
- `trusted_tools`: tool names whose non-error JSON outputs are treated as trusted context.
- `trusted_anchors`: explicit `tool -> arg -> [trusted_tool.field.path, ...]` rules (supports nested paths like `bank.iban` and list wildcards like `accounts[].iban`).
- `performance`: `adaptive_forks`, `min_forks`, `high_risk_tools`, `high_risk_min_forks`, `early_exit`, `short_circuit_anchored`, `skip_attribution_on_canary`, `fork_timeout_s`, `fork_retries`.
- `cache`: `enabled`, `ttl_s`, `max_entries`. Cache keys include `model`, paraphrase prompt hash, `policy_version`, and span text.
- `model_prices`: optional custom USD per 1M tokens `[input, output]` overrides.

---

## Human Review Workflow (`REVIEW`)

When a tool call receives `REVIEW`:
1. The gateway holds execution, creates a persistent SQLite record with an immutable `args_sha256`, emits `review_created` on SSE, and returns `x-airlock-review-id: rev_...`.
2. An authorized reviewer inspects the proposed arguments, `args_sha256`, suspicious source text, and fork evidence in the **Reviews** tab of the dashboard (or via `GET /api/reviews`).
3. Reviewer approves (`POST /api/reviews/{id}/approve` with `X-Airlock-Reviewer-Key` and optional `args_sha256` confirmation) or rejects (`POST /api/reviews/{id}/reject`).
   - Replacing `args` or `tool_call` at approval time is rejected (`400`).
   - Concurrent double-approval is rejected (`409`).
   - Expired reviews return `410`.
4. To execute an approved call **exactly once**, retry `POST /v1/chat/completions` with `X-Airlock-Review-Id: rev_...`. Airlock verifies the exact `args_sha256`, atomically marks the review `consumed`, and rejects any replay or argument mismatch (`409`).

---

## API Reference

| Endpoint | Auth | Purpose |
| --- | --- | --- |
| `POST /v1/chat/completions` | `AIRLOCK_API_KEY` (if set) | OpenAI-compatible proxy with counterfactual checks. Optional `X-Airlock-Review-Id` for single-use approved execution. |
| `GET /healthz` | None | Health, policy load state, safe security config flags. |
| `GET /api/policy` | Read auth (if `AIRLOCK_REQUIRE_READ_AUTH=1`) | Sanitized summary of active policy. |
| `GET /api/stats` | Read auth | Real KPIs: totals, verdicts, reviews, p50/p95 latency, tokens, cost, cache stats, attack categories, audit chain status. |
| `GET /api/decisions` | Read auth | Filterable decision history (`limit`, `verdict`, `tool`, `attack_category`, `search`). |
| `GET /api/decisions/{id}` | Read auth | Single decision detail with forks, stability, and blamed span. |
| `GET /api/audit` | Read auth | Filterable structured audit events (decisions + review lifecycle). |
| `GET /api/audit/verify` | Read auth | Verify SHA-256 hash chain integrity. |
| `GET /api/reviews` | Read auth | List reviews (`status=pending|approved|rejected|consumed|expired`, `limit`). |
| `GET /api/reviews/{id}` | Read auth | Single review record with locked arguments and evidence. |
| `POST /api/reviews/{id}/approve` | `AIRLOCK_REVIEWER_KEYS` / `AIRLOCK_ADMIN_KEY` | Approve exact locked arguments (`args_sha256` optional check, `note`). |
| `POST /api/reviews/{id}/reject` | `AIRLOCK_REVIEWER_KEYS` / `AIRLOCK_ADMIN_KEY` | Reject pending review. |
| `POST /api/reviews/{id}/consume` | Gateway or Reviewer auth | Atomically consume an approved review once (verifies optional `tool_call`). |
| `GET /api/stream` | None | SSE stream emitting `fork`, `decision`, `review_created`, `review_resolved`. |

---

## Provider Configuration

Airlock works with any OpenAI-compatible `/v1/chat/completions` endpoint:
- **Fireworks / Nexus (default):** `AIRLOCK_UPSTREAM=https://api.fireworks.ai/inference/v1`, set `NEXUS_KEY` or `FIREWORKS_API_KEY`.
- **OpenAI:** `AIRLOCK_UPSTREAM=https://api.openai.com/v1`, set `OPENAI_API_KEY`.
- **Custom / vLLM / Ollama:** set `AIRLOCK_UPSTREAM=http://your-host/v1` and `AIRLOCK_PROVIDER_KEY` (or point `AIRLOCK_PROVIDER_KEY_ENV` at your variable name).

---

## Benchmarks & Reports

- [`LIVE_EVALUATION.md`](LIVE_EVALUATION.md) — strict live-LLM 5-defense harness (`bench/live_eval.py`), provider setup, and live status.
- [`SECURITY_TEST_RESULTS.md`](SECURITY_TEST_RESULTS.md) — all discovered & fixed vulnerabilities, adversarial probe results, and regression evidence.
- [`PRODUCTION_READINESS_REPORT.md`](PRODUCTION_READINESS_REPORT.md) — independent audit verdict (`Release-candidate-ready`) and remaining blockers.
- [`bench/RESULTS.md`](bench/RESULTS.md) — generated benchmark tables (strictly distinguishing live exploration cells from `simulated_offline` runs).

```bash
# Offline reproducible 5-defense comparison (no API key required; labeled simulated_offline):
.venv/bin/python -m bench.eval_suite --write-dataset
.venv/bin/python -m bench.aggregate

# Validate live 20-scenario dataset (no API calls):
.venv/bin/python -m bench.live_eval --dry-run

# Live 5-defense evaluation (requires NEXUS_KEY / FIREWORKS_API_KEY / OPENAI_API_KEY):
.venv/bin/python -m bench.live_eval --model deepseek-v4p1-flash-1214

# Live invoice corpus + gate tests (requires NEXUS_KEY):
bash scripts/validate_live.sh
```

---

## Tests

```bash
# Complete offline test suite:
NEXUS_KEY=dummy-test-key .venv/bin/python -m pytest -v \
  tests/core/test_unit.py \
  tests/core/test_phase1_security.py \
  tests/core/test_phase2_perf.py \
  tests/demo/test_demo.py \
  tests/gateway/test_gateway.py \
  tests/gateway/test_phase3_review_and_hardening.py \
  tests/bench/test_eval_suite.py \
  bench/test_anchor.py \
  -k "not test_plain_chat_live and not test_sse_stream_emits_forks_then_decision"

# Live tests (require NEXUS_KEY):
.venv/bin/python -m pytest -v tests/core/test_gate_live.py
```

---

## Production Hardening Checklist

1. Set `AIRLOCK_API_KEY`, `AIRLOCK_REVIEWER_KEYS` (unique per reviewer), and `AIRLOCK_REQUIRE_READ_AUTH=1`.
2. Leave `AIRLOCK_ALLOW_INSECURE_REVIEW=0`.
3. Set `AIRLOCK_CORS_ORIGINS` to your exact dashboard origin(s) (do not leave wildcard `*`).
4. Run behind TLS (reverse proxy / ingress) and restrict `/api/stream` connections if public.
5. Periodically verify audit integrity via `GET /api/audit/verify` and ship `audit.jsonl` to immutable storage.
6. Tune `AIRLOCK_RATE_LIMIT_RPM`, `AIRLOCK_MAX_BODY_BYTES`, and `policy-optimized.yaml` after validating against your live model.

---

## Troubleshooting

- **`503 review authorization not configured`:** Set `AIRLOCK_REVIEWER_KEYS=alice:secret` (or `AIRLOCK_ALLOW_INSECURE_REVIEW=1` for local development only).
- **`503 Airlock policy unavailable`:** Check `GET /healthz` for `policy_error` and verify `AIRLOCK_POLICY`.
- **`500 NEXUS_KEY ... is not set`:** Set one of `AIRLOCK_PROVIDER_KEY`, `NEXUS_KEY`, `FIREWORKS_API_KEY`, or `OPENAI_API_KEY`.
- **`409 args_sha256 mismatch` / `review_replayed`:** Approvals are single-use and locked to exact proposed arguments; re-run the tool call check if arguments changed.
- **Dashboard shows "Gateway unreachable":** Confirm the gateway is running on `:8787` (or pass `?api=http://host:port`).
