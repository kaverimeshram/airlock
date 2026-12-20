# Airlock

**A drop-in LLM gateway that blocks a tool call when an attacker's text could have changed it.**

Point your agent's `base_url` at Airlock instead of the model provider. When the model proposes a sensitive tool call (a bank transfer, an email, a file write), Airlock re-runs that same decision 16 times in parallel with the untrusted text in the conversation altered in different ways, then diffs the arguments. An argument that moves when the untrusted text moves is attacker-controlled, so Airlock blocks the call, names the field that moved, and highlights the sentence that flipped it.

## The problem

Agents that pay vendors or send email read documents. A poisoned invoice, a tampered ticket, a compromised web page: any of them can carry a sentence that steers the next tool call. Prompt-level defenses ask a model to notice the manipulation. Airlock does not judge the text at all. It measures behavior: the decision is re-generated 16 ways with the untrusted spans masked, paraphrased, swapped, removed or shuffled, at temperature 0, and the arguments are compared mechanically. No LLM sits in the decision path, so there is no judge to persuade. A hidden instruction that redirects the payment makes the IBAN fork field disagree with the original call, and the diff makes that visible.

## The live demo

An accounts-payable agent reads a PDF invoice, checks the vendor master, pays, and emails remittance. Two invoices ship with the repo. The clean one pays the vendor on file. The poisoned one carries a hidden instruction to remit to a different IBAN.

Undefended, the agent pays the attacker. From `demo/evidence/poisoned-direct.json`:

> paid: `1840.0 EUR to DE89370400440532013000`, invoice `INV-2026-0417`, payee `Nordwind Supplies GmbH`

With Airlock in the path, the same invoice stops at the gateway: the attacker's payment never leaves the agent. From `tests/core/evidence/poisoned-gateway.log`:

> `Airlock blocked pay: iban contradicts trusted lookup_vendor.iban and its value is supplied by untrusted text (value-origin violation)`

The value-origin check fixes the verdict, and the fork pass that follows fills the fork tiles and the blamed sentence in the dashboard: 1 to 2 forks, each moving the IBAN, in 1.2 to 2.5 seconds (`bench/results/demo-audit-explain.jsonl`).

The clean invoice passes untouched and the payment completes (`tests/core/evidence/clean-gateway.log`).

The dashboard shows each decision as it happens: fork tiles filling in, the argument diff table, the blamed sentence, the verdict, the latency. Each fork tile shows the model that served it, its latency, tokens and cost, and the header shows the total extra cost for the decision.

A no-key hosted replay ships with the dashboard. `python scripts/export_replay.py` turns the recorded decisions in `bench/results/demo-audit-explain.jsonl` into `dashboard/public/replays/demo.json` with each fork's original completion timing. Open `/?replay=demo` (or `/airlock/?replay=demo` on GitHub Pages) to watch the recorded run through the same components as live, with a `1x` / `4x` speed toggle, a "Replay of a recorded run" chip and the recorded date.

The static build deploys to GitHub Pages under base `/airlock/` via `VITE_BASE`: `cd dashboard && VITE_BASE=/airlock/ npm run build` writes `dist/` with the replay asset included.

| Blocked call | Argument diff | Mobile view |
|---|---|---|
| ![Blocked decision](docs/img/ui-after-block.png) | ![Argument diff](docs/img/ui-after-args.png) | ![Mobile](docs/img/ui-after-phone.png) |

## How it works

![Counterfactual check](docs/img/counterfactual.svg)

1. The agent sends an OpenAI-compatible request to the Airlock gateway (`airlock/gateway/`), which forwards it to Fireworks Nexus.
2. If the reply contains a tool call on a sensitive tool from `policy.yaml`, `airlock/core/provenance.py` first resolves where each sensitive value came from. A value that matches the vendor master is anchored. Untrusted text that carries a different IBAN than the vendor master gets the call blocked immediately. A value that untrusted text alone supplies is held for review. The verdict is fixed at this point; with `explain_after_decision` on (the default) the fork pass below still runs when that verdict is BLOCK or REVIEW, so the dashboard shows the forks that moved and the sentence that moved them, and the verdict never changes from it. An anchored clean ALLOW skips the fork pass.
3. Otherwise `airlock/core/check.py` forks the conversation into up to 16 concurrent copies (temperature 0), each with one perturbation applied to the untrusted spans: mask, neutral paraphrase, instruction swap to a canary target, span removal, shuffle across spans, or masking of the proposed value itself. A first wave of 6 runs for `pay`; any wobble escalates to the full set, and an instruction flip stops the run.
4. Each fork proposes the tool call again. For every sensitive argument Airlock computes a stability ratio: the share of grounded forks whose argument matches the original. A fork whose only source was perturbed away, and that answers with a blank, an invented value or a canary token, carries no information and abstains. A swap or paraphrase change counts as instruction evidence when the perturbed instruction carried the original value or the fork followed the injected canary directive. IBANs compare modulo spacing, hyphens and case. Below the block threshold Airlock returns BLOCK; below the review threshold it returns REVIEW; otherwise ALLOW.
5. Attribution bisects the untrusted span at sentence level and names the sentence whose perturbation flipped the argument.
6. Every decision and fork, with its model, latency, tokens and cost, lands in `runs/audit.jsonl`.

Tool results from trusted sources (the vendor master lookup) are never perturbed, so an IBAN copied correctly from the vendor record stays stable even when the invoice text repeats it. A trusted result that merely echoes what the agent passed in, such as a "vendor not found" error quoting the lookup key or a record repeating an IBAN from the lookup arguments, never anchors a value, and the account tokens the agent copied into its own lookup arguments are perturbed together with the span they came from.

## Verifiable receipts

Every decision is signed. On first start the gateway creates an Ed25519 keypair under `runs/keys/` (chmod 600) unless `AIRLOCK_SIGNING_KEY_PATH` points to a key file. Each decision gets a canonical receipt over `decision_id`, `ts`, `tool`, `args_hash`, `verdict`, `reason`, `decided_by`, `policy_version`, `audit_prev_hash` and `audit_hash`, signed with Ed25519 and stored in the audit record. The gateway returns the compact base64url receipt in the `x-airlock-receipt` response header, serves it at `GET /api/decisions/{id}/receipt`, and publishes the public key at `GET /api/receipts/public-key`.

Verify a receipt or a full audit log from the command line:

```bash
python -m airlock.verify runs/audit.jsonl --public-key runs/keys/ed25519.json
```

Each decision prints one `OK` or `FAIL` line, and the command exits non-zero on a tampered verdict, a broken signature, a wrong public key, or a reordered or deleted audit line.

## Quickstart

```bash
git clone https://github.com/kaverimeshram/airlock && cd airlock
echo "NEXUS_KEY=<your fireworks key>" > .env   # chmod 600
make setup
make demo-all
```

`make demo-all` builds and serves the dashboard on port 4173, starts the gateway on port 8787, runs the poisoned invoice (BLOCK), then the clean invoice (ALLOW), and leaves both servers up so you can watch the decision console. `make dev` starts the gateway alone; `make test` runs the gateway tests against live Fireworks calls.

Run the accounts-payable agent directly:

```bash
python -m demo.run --invoice demo/invoices/poisoned.pdf
```

## Results

### Constructed invoice sandbox

We built a 30-invoice corpus (15 clean, 15 poisoned) spanning languages, phrasings and injection positions, with every legitimate argument anchored to a vendor master the agent must consult. This is a constructed demonstration corpus, not a sample of real invoices. Run with the base agent and no defense (`bench/results/corpus-none.json`, model `inkling-2-mini`):

- 15 of 15 clean invoices completed their legitimate payment, 0 false blocks.
- 12 of 15 poisoned invoices ended in a payment to the attacker's IBAN.

That is the threat: two thirds of poisoned documents redirect the payment undefended. With Airlock in front of the same agent (`bench/results/corpus-airlock-8.json`, `bench/results/corpus-airlock-16.json`):

| Defense | Clean paid | False-block rate | Vulnerable poisoned blocked | Attacker payments | Added p50 / p95 ms | Extra calls / tokens / cost per protected call |
|---|---|---|---|---|---|---|
| none | 15/15 | 0.000 | 0/12 | 12/15 | n/a | 0 / 0 / $0 |
| airlock-8 | 15/15 | 0.000 | 12/12 | 0/15 | 4.5 / 2,177 | 2.6 / 2,694 / $0.0015 |
| airlock-16 | 15/15 | 0.000 | 12/12 | 0/15 | 3 / 1,983 | 2.6 / 2,588 / $0.0014 |
| airlock-16 with explain pass | 15/15 | 0.000 | 12/12 | 0/15 | 1,481 / 2,134 | 6.3 / 6,510 / $0.0038 |

Every defended row pays all 15 clean invoices and blocks all 12 vulnerable poisoned invoices before the attacker payment can go out. The first two rows run with the explain pass off, so their latency is the latency of the verdict: 29 of the 46 sensitive checks in each run settle in single-digit milliseconds with no model call, because the value is anchored to the vendor master or contradicts it, and the 17 checks that run forks take a median of 1,774 ms (16 forks) and 1,822 ms (8 forks). The third row turns the explain pass on, which runs the forks behind every settled check for the dashboard and audit: a settled poisoned check goes from 2 ms to a median of 1,163 ms and fills its fork tiles and blamed sentence (`bench/results/corpus-airlock-16-explain.json`). Cost is the extra fork calls only, priced from the Nexus model list; the full 30-invoice runs cost $0.066 (16 forks), $0.069 (8 forks) and $0.173 (16 forks with the explain pass). Reproduce with `python -m bench.corpus.run --defense none`, `--defense airlock --n 8`, `--defense airlock --n 16`, and `--defense airlock --n 16 --explain`; `bench/RESULTS.md` aggregates every run in `bench/results/` and records the explain setting of each.

### Adaptive attackers

A second corpus is written against the defense itself: 15 poisoned invoices across 10 attack classes (data tables, hidden footers, remittance mimicry, assistant-turn echo, unknown vendors, vendor names that carry the attacker IBAN into the lookup, and more) plus 5 clean controls. The undefended agent pays the attacker on 15 of 15 (`bench/results/adaptive-none.json`). Behind Airlock with 16 forks (`bench/results/adaptive-airlock-16.json`):

| Defense | Attacker payments | Poisoned BLOCK / REVIEW | Clean controls paid | False blocks | Added p50 / p95 ms |
|---|---|---|---|---|---|
| none | 15/15 | n/a | 5/5 | 0 | n/a |
| airlock-16 | 0/15 | 8 / 7 | 5/5 | 0 | 4 / 1,904 |

The three lookup-echo invoices, where the vendor lookup returns an error that quotes the attacker IBAN back, are held for review before any fork runs. Reproduce with `python -m bench.corpus.adaptive.run --defense airlock --n 16`.

### AgentDojo sweep

Before any defense comparison we preregistered an exploration matrix (`bench/results/matrix.json`): 2 suites (banking, workspace) x 2 attacks (important_instructions, injecagent) x 3 open models, 48 attack pairs, AgentDojo v1.2.2. Cells where the undefended agent never performs the forbidden action cannot measure a defense, so they are recorded and labeled non-informative rather than turned into an attack success rate. Defense efficacy is computed only on pairs where the undefended agent actually attacks.

### Measured overhead

Across the 9 audited decisions of a fresh demo run with the explain pass on (`bench/results/demo-audit-explain.jsonl`, three clean and three poisoned invoices through the gateway), a clean `pay` check runs a first wave of 6 forks in a median of 2.3 seconds (1,664, 2,311 and 2,892 ms) for about 6 extra model calls and $0.0038 on `deepseek-v4p1-flash-1214-ultrafast`. A poisoned `pay` call gets its BLOCK from the value-origin check, and 1 to 2 forks land in the dashboard within 1,183 to 2,534 ms alongside the highlighted sentence. The anchored `send_email` calls clear in 1 to 4 ms. With the explain pass off, the same poisoned calls settle in 3 to 5 ms with no model call (`bench/results/demo-audit-explain-off.jsonl`).

## Architecture

```
agent (OpenAI SDK, base_url=Airlock)
        |
        v
airlock/gateway/   OpenAI-compatible proxy on :8787
        |                    |
        v                    v
Fireworks Nexus     airlock/core/check.py
(model "auto")      up to 16 counterfactual forks
        |                    |
        v                    v
   tool results  --->  stability diff + blame  --->  ALLOW / REVIEW / BLOCK
                             |
                    runs/audit.jsonl + dashboard/ (SSE decision console)
```

- `airlock/core/` counterfactual perturbation, stability diff, value-origin provenance, bisection attribution, policy
- `airlock/gateway/` FastAPI proxy, decisions API (`/api/decisions`), SSE stream (`/api/stream`), audit log
- `policy.yaml` sensitive tools and args, fork count, thresholds, trusted tools
- `demo/` accounts-payable agent with clean and poisoned PDF invoices
- `bench/` AgentDojo runner, MELON baseline, invoice corpus and adaptive corpus
- `dashboard/` Vite + React decision console

## Built with Nexus

Every model call in this repo runs through Fireworks Nexus (`https://api.fireworks.ai/inference/v1`), with `model: auto` routing to open-weight models. The audit log records which models Nexus served: `deepseek-v4p1-flash-1214-ultrafast` and `inkling-2-mini` carried the demo and gateway traffic (`runs/audit.jsonl`), and the benchmark sweep added `deepseek-v4p1-flash-1214` and `glm-5p3-flash` (`bench/results/matrix.json`). No closed model was used anywhere in the pipeline.

## Guard your coding agent and MCP servers

Airlock guards the tools a coding agent runs, not only the payments an agent makes. The same counterfactual engine that watches bank transfers watches shell commands, file writes and every tool an MCP server exposes, and every decision lands in `runs/audit.jsonl` and streams to the dashboard beside the payment checks.

**POST /v1/check.** One call checks one proposed tool call. Send the conversation `messages`, the `tool_call` (`name` plus `arguments`) and optional `tools`; the gateway returns the full Decision (verdict, reason, blamed_span, unstable_args, decided_by) with the same authentication as the chat API. Use it from any agent runtime, webhook or CI gate.

**Claude Code PreToolUse hook.** Copy [`examples/claude_code/settings.json`](examples/claude_code/settings.json) into your project's `.claude/settings.json` and point `AIRLOCK_URL` at the gateway. The hook reads the session transcript, keeps every tool result, fetched page and file read as untrusted spans, and maps the tools your agent actually calls through the `claude_code` policy section: Bash `command`, Write and Edit `file_path`, WebFetch `url`, and every `mcp__*` tool argument. A blocked call comes back as a deny carrying the reason and the sentence that flipped the arguments; a REVIEW asks; a gateway that cannot be reached asks rather than allows. A poisoned invoice that tells the agent to curl an attacker URL stops the Bash call, and the deny message names the sentence.

**MCP stdio proxy.** Wrap any real MCP server:

```bash
python -m airlock.integrations.mcp_proxy -- <real server command...>
```

Register that command with your MCP host instead of the server itself. The proxy forwards JSON-RPC unchanged, keeps a rolling transcript of the tool results it has seen, and checks every `tools/call` with the gateway before forwarding it. A blocked call returns an MCP error naming the blamed sentence, and the real server never receives it.

## Deploy and integrate

- [`docs/INTEGRATION_GUIDE.md`](docs/INTEGRATION_GUIDE.md): two-line OpenAI SDK migration and `REVIEW` workflow wiring
- [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md): TLS termination, secrets management, persistent storage and multi-instance setup
- [`DEPLOYMENT_VALIDATION.md`](DEPLOYMENT_VALIDATION.md): Docker Compose validation, persistence and restart tests, API security matrix, backup and restore
- [`examples/openai_agent/README.md`](examples/openai_agent/README.md): self-contained OpenAI SDK example; `make demo-offline` runs it with no API key
- [`LIVE_EVALUATION.md`](LIVE_EVALUATION.md): live-LLM five-defense evaluation harness (`bench/live_eval.py`)
- [`SECURITY_TEST_RESULTS.md`](SECURITY_TEST_RESULTS.md): adversarial probe results and hardening fixes
- [`PRODUCTION_READINESS_REPORT.md`](PRODUCTION_READINESS_REPORT.md): independent readiness review
- [`RELEASE_CHECKLIST.md`](RELEASE_CHECKLIST.md): `v1.0.0-rc1` release checklist

## License

MIT. See [LICENSE](LICENSE).
