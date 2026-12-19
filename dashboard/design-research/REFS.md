# Design references (dashboard)

Category: security / observability console for an LLM gateway. Density: terminal, not consumer.

1. **Linear (linear.app, dark system, tokens from ~/.config/design-md/designs/linear.app.md)**
   - Canvas #010102, surface-1 #0f1011, hairline #23252a, ink #f7f8f8, muted #8a8f98.
   - Measured type: display 28/40/56 px weight 500-600 with -0.2 to -1.8 px tracking; body 16 px 1.5 line-height.
   - Steal: hairline-bordered panels on near-black, one accent reserved for the active state, dense metadata rows.

2. **Stripe Dashboard (dashboard.stripe.com, observed product conventions)**
   - Light-neutral default, but the pattern stolen is the event timeline: each row is a discrete event with status chip, object id in mono, timestamp right-aligned, and a detail pane that opens beside the list.
   - Steal: master-detail history rail beside a detail chamber; verdict/status always a chip, never plain text.

3. **Datadog / Grafana alert console (observed product conventions)**
   - Status palette: green #56c596 / amber #e3a63a / red #e2604a on dark panels, status conveyed by color + label, never color alone.
   - Steal: the 16-cell grid of live probes (like a service health grid) as the focal object; each cell is a fork result, flips light up.

Not-like: generic purple-gradient AI dashboard, KPI tiles over a gray table.
