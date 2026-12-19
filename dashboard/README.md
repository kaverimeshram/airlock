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

## Gateway API used

- `GET /api/decisions` history, newest first
- `GET /api/decisions/{id}` single decision
- `GET /api/stream` SSE: `fork` `{decision_id, fork}` per completed fork, `decision` `{decision}` at the end

## Screens

- History rail: every decision with verdict chip, tool, time, latency. Click to inspect.
- Verdict stamp + stat strip: ALLOW / REVIEW / BLOCK, latency, forks, moved args, flipped forks, tokens, models served.
- Fork chamber: one tile per fork, fills live as SSE events arrive; tiles that changed an argument light up red.
- Argument diff: proposed value, every value seen across forks, stability bar, perturbations that flipped it.
- Blamed span: the untrusted sentence that moved the argument, when isolation succeeded.
