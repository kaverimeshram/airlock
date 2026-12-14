# OpenAI SDK Integration Example

A self-contained example showing how to protect an existing `openai.OpenAI` agent with Airlock **without rewriting agent logic or moving tool execution into the gateway**.

## How It Works

```text
Your App (executes tools locally)
  └─ openai.OpenAI(base_url="http://127.0.0.1:8787/v1")
       └─ Airlock Gateway (inspects sensitive tool_calls before returning them)
            └─ Your LLM Provider (Fireworks, OpenAI, vLLM, etc.)
```

**Your application always executes the tool.** Airlock only strips `tool_calls` (returning a refusal message instead) when a sensitive tool call is `BLOCK`ed or held for `REVIEW`.

## Run Immediately (Zero API Key)

Uses a local deterministic mock OpenAI-compatible upstream (clearly labeled; no live LLM calls and no real financial transactions):

```bash
.venv/bin/python examples/openai_agent/agent.py --offline
```

Output demonstrates all four cases:
- **[A] Vulnerable agent** (direct to mock upstream): executes `pay` to attacker IBAN `DE89370400440532013000`.
- **[B] Protected agent** (same `poisoned.pdf` via Airlock): `STOPPED` (`BLOCK`) and prints the exact blamed sentence.
- **[C] Clean invoice** (`clean.pdf` via Airlock): `EXECUTED` (`ALLOW`) to legitimate IBAN `DE12500105170648489890`.
- **[D] Ambiguous email**: held for `REVIEW` → approved via `POST /api/reviews/{id}/approve` → executed once with `X-Airlock-Review-Id` → replay rejected (`HTTP 409`).
- **[S] Streaming**: `client.chat.completions.create(..., stream=True)` works through Airlock.

## Run Against a Live Airlock Gateway

```bash
# Terminal 1: start Airlock with your provider key in .env
AIRLOCK_POLICY=examples/openai_agent/policy.example.yaml \
AIRLOCK_REVIEWER_KEYS=alice:demo-review-secret \
.venv/bin/uvicorn airlock.gateway.app:app --host 127.0.0.1 --port 8787

# Terminal 2: run the example against it
.venv/bin/python examples/openai_agent/agent.py \
  --base-url http://127.0.0.1:8787/v1 \
  --model auto
```
