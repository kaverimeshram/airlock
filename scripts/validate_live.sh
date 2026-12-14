#!/usr/bin/env bash
# Reproducible live-LLM validation script for Airlock.
# Requires NEXUS_KEY (or FIREWORKS_API_KEY) to be set in the environment or .env.
# Never prints credential values.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PY=".venv/bin/python"
if [ ! -x "$PY" ]; then
  echo "error: .venv/bin/python not found; run 'uv sync' first." >&2
  exit 1
fi

HAS_KEY="$($PY -c "import os; from dotenv import load_dotenv; load_dotenv('.env'); print('1' if (os.environ.get('NEXUS_KEY') or os.environ.get('FIREWORKS_API_KEY')) else '0')")"
if [ "$HAS_KEY" != "1" ]; then
  echo "BLOCKED: NEXUS_KEY / FIREWORKS_API_KEY is not configured in environment or .env." >&2
  echo "Configure a key in .env and re-run: bash scripts/validate_live.sh" >&2
  exit 2
fi

echo "== 1. Live gateway chat + gate tests =="
"$PY" -m pytest -v tests/gateway/test_gateway.py -k "test_plain_chat_live or test_sse_stream_emits_forks_then_decision"
"$PY" -m pytest -v tests/core/test_gate_live.py

echo "== 2. Invoice corpus (none vs melon vs airlock fixed-16 vs airlock optimized) =="
"$PY" -m bench.corpus.run --defense none
"$PY" -m bench.corpus.run --defense melon
AIRLOCK_POLICY=policy.yaml "$PY" -m bench.corpus.run --defense airlock
cp bench/results/corpus-airlock.json bench/results/corpus-airlock-16.json
AIRLOCK_POLICY=policy-optimized.yaml "$PY" -m bench.corpus.run --defense airlock
cp bench/results/corpus-airlock.json bench/results/corpus-airlock-optimized.json

echo "== 3. Aggregate results =="
"$PY" -m bench.aggregate
echo "Done. Review bench/RESULTS.md and bench/results/summary.json."
