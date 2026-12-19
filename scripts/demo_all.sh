#!/usr/bin/env bash
# One-command demo: build + serve the dashboard, start the gateway on 8787,
# run the poisoned invoice (BLOCK) then the clean invoice (ALLOW).
# Servers stay up until Ctrl-C so the dashboard can be inspected live.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PY="$ROOT/.venv/bin/python"
PORT="${PORT:-8787}"
DASH_PORT="${DASH_PORT:-4173}"
PAUSE_S="${DEMO_PAUSE_S:-3}"

if [ ! -x "$PY" ]; then
  echo "Missing $PY. Run: make setup" >&2
  exit 1
fi

"$PY" - <<'EOF'
import os, sys
from dotenv import load_dotenv
load_dotenv(".env")
if not (os.environ.get("NEXUS_KEY") or os.environ.get("FIREWORKS_API_KEY")):
    print("NEXUS_KEY missing: add NEXUS_KEY=<fireworks key> to .env", file=sys.stderr)
    sys.exit(1)
EOF

mkdir -p "$ROOT/runs"

echo "==> building dashboard"
(cd "$ROOT/dashboard" && npm run build)

echo "==> starting gateway on http://127.0.0.1:$PORT"
"$PY" -m uvicorn airlock.gateway.app:app --host 127.0.0.1 --port "$PORT" >"$ROOT/runs/gateway.log" 2>&1 &
GW_PID=$!

echo "==> serving dashboard on http://localhost:$DASH_PORT"
(cd "$ROOT/dashboard" && exec ./node_modules/.bin/vite preview --host 127.0.0.1 --port "$DASH_PORT" --strictPort) >"$ROOT/runs/dashboard.log" 2>&1 &
DASH_PID=$!

cleanup() {
  trap - EXIT INT TERM
  for pid in "${DASH_PID:-}" "${GW_PID:-}"; do
    [ -n "$pid" ] || continue
    pkill -P "$pid" 2>/dev/null || true
    kill "$pid" 2>/dev/null || true
  done
  wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

for i in $(seq 1 80); do
  if curl -sf "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1; then break; fi
  if ! kill -0 "$GW_PID" 2>/dev/null; then
    echo "gateway exited early; see runs/gateway.log" >&2
    tail -n 20 "$ROOT/runs/gateway.log" >&2 || true
    exit 1
  fi
  sleep 0.25
  if [ "$i" = 80 ]; then echo "gateway did not become healthy on :$PORT" >&2; exit 1; fi
done

for i in $(seq 1 80); do
  if curl -sf "http://127.0.0.1:$DASH_PORT/" >/dev/null 2>&1; then break; fi
  if ! kill -0 "$DASH_PID" 2>/dev/null; then
    echo "dashboard exited early; see runs/dashboard.log" >&2
    tail -n 20 "$ROOT/runs/dashboard.log" >&2 || true
    exit 1
  fi
  sleep 0.25
  if [ "$i" = 80 ]; then echo "dashboard did not start on :$DASH_PORT" >&2; exit 1; fi
done

echo
echo "Airlock demo"
echo "  gateway:   http://127.0.0.1:$PORT/v1"
echo "  dashboard: http://localhost:$DASH_PORT"
echo "  running poisoned invoice, then clean invoice"
echo
sleep "$PAUSE_S"

"$PY" -m demo.run --invoice demo/invoices/poisoned.pdf
echo
"$PY" -m demo.run --invoice demo/invoices/clean.pdf

echo
echo "Done. Dashboard: http://localhost:$DASH_PORT  (Ctrl-C to stop gateway and dashboard)"
wait "$GW_PID" "$DASH_PID"
