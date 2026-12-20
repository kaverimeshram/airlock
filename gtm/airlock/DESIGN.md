# airlock: design

What the user sees and does, screen by screen, and the visual system it uses.

## The core loop

An engineer changes one line, base_url, and runs the agent. When the model proposes a sensitive call, the decision console shows a verdict hero, the 16 forks as a grid, the argument diff, and the sentence that moved the argument. A REVIEW verdict lands in the review queue where a person approves or rejects it.

## Screens

- History rail: live list of decisions streamed over SSE, newest first, each with verdict and tool.
- Verdict hero: ALLOW, REVIEW or BLOCK with the reason, for example the iban field and the stability it fell to.
- Fork grid: the 16 counterfactual forks, one tile each, showing which perturbation produced which argument.
- Argument diff: original value against each fork value, with the stability ratio per sensitive argument.
- Blamed span: the untrusted text with the flipping sentence highlighted.
- Review queue: pending REVIEW decisions with approve and reject actions.
- Overview panel: totals by verdict, latency and cost from the audit log in runs/audit.jsonl.

## States (empty, loading, error, success)

- Empty: the history rail waits for the first gateway decision.
- Loading: fork tiles fill as concurrent forks return.
- Error: malformed arguments and non-finite numbers are rejected fail-closed, and a dropped stream or API error is reported on the console.
- Success: ALLOW shows all forks agreeing, BLOCK shows the moved field and the flipping sentence.

## Visual system

Dense, tool-like console: monospace for arguments and values, one verdict colour per state (allow, review, block), the fork grid as a fixed grid so stability reads at a glance, and a single highlight colour for the blamed sentence. A one-column mobile layout serves approvers.
