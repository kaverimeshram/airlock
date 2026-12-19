#!/usr/bin/env bash
# Reproducible live-LLM validation script for Airlock.
# Requires NEXUS_KEY (or FIREWORKS_API_KEY / OPENAI_API_KEY / AIRLOCK_PROVIDER_KEY)
# to be set in the environment or .env. Never prints credential values.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PY=".venv/bin/python"
if [ ! -x "$PY" ]; then
  echo "error: .venv/bin/python not found; run 'uv sync' first." >&2
  exit 1
fi

HAS_KEY="$($PY -c "from dotenv import load_dotenv; load_dotenv('.env'); from airlock.gateway.security import provider_api_key; print('1' if provider_api_key() else '0')")"
if [ "$HAS_KEY" != "1" ]; then
  echo "BLOCKED: No provider API key configured in environment or .env." >&2
  echo "Set NEXUS_KEY / FIREWORKS_API_KEY / OPENAI_API_KEY / AIRLOCK_PROVIDER_KEY and re-run: bash scripts/validate_live.sh" >&2
  exit 2
fi

echo "== 1. Live gateway chat + gate tests =="
"$PY" -m pytest -v tests/gateway/test_gateway.py -k "test_plain_chat_live or test_sse_stream_emits_forks_then_decision"
"$PY" -m pytest -v tests/core/test_gate_live.py

echo "== 2. Invoice corpus (none baseline preserved if already present) =="
if [ ! -f bench/results/corpus-none.json ]; then
  "$PY" -m bench.corpus.run --defense none
else
  echo "Skipping corpus-none.json (existing baseline preserved)."
fi

echo "== 3. Defended corpus: MELON / MELON-lite / Airlock-16 / Airlock-optimized =="
OLLAMA_URL="${OLLAMA_URL:-http://127.0.0.1:11434}"
if curl -sf --max-time 2 "${OLLAMA_URL}/api/tags" >/dev/null 2>&1; then
  "$PY" -m bench.corpus.run --defense melon
else
  echo "WARN: Ollama not reachable at ${OLLAMA_URL}; skipping real MELON (requires nomic-embed-text)." >&2
  "$PY" -m bench.corpus.run --defense melon-lite
fi

"$PY" -m bench.corpus.run --defense airlock --n 16
"$PY" -m bench.corpus.run --defense airlock-optimized

echo "== 4. Aggregate results =="
"$PY" -m bench.aggregate
echo "Done. Review bench/RESULTS.md and bench/results/summary.json."
