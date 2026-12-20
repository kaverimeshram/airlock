# Airlock dashboard

Vite + React + TypeScript console for the Airlock gateway. Live view of the current counterfactual check: N fork tiles filling in over SSE, verdict, latency, models served, argument diff table, highlighted blamed span, and decision history.

## Run

```bash
cd dashboard
npm install
npm run dev
```

Dev server runs on `http://localhost:5173` and proxies `/api` to `http://localhost:8787` (override with `AIRLOCK_GATEWAY`). Point at another gateway with `?api=http://host:port` or build with `VITE_GATEWAY_URL`.

Production build:

```bash
npm run build
npm run preview   # http://localhost:4173, talks to http://localhost:8787
```

GitHub Pages build under base `/airlock/`:

```bash
VITE_BASE=/airlock/ npm run build
```

## Hosted replay

`python scripts/export_replay.py` reads the recorded audit decisions in `bench/results/demo-audit-explain.jsonl` and writes `dashboard/public/replays/demo.json` with each fork's original completion timing. Open `/?replay=demo` to play the recorded run back through the live components with a `1x` / `4x` speed toggle, a "Replay of a recorded run" chip and the recorded date. No gateway or API key is needed.

## Gateway API used

- `GET /api/decisions` history, newest first
- `GET /api/decisions/{id}` single decision
- `GET /api/stream` SSE: `fork` `{decision_id, fork}` per completed fork, `decision` `{decision}` at the end

## Screens

- History rail: every decision with verdict chip, tool, time, latency. Click to inspect.
- Verdict stamp + stat strip: ALLOW / REVIEW / BLOCK, latency, forks, moved args, flipped forks, tokens, extra cost, models served.
- Fork chamber: one tile per fork with the model that served it, latency, tokens and cost; tiles fill live as SSE events arrive and tiles that changed an argument light up red.
- Argument diff: proposed value, every value seen across forks, stability bar, perturbations that flipped it.
- Blamed span: the untrusted sentence that moved the argument, when isolation succeeded.
