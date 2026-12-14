# Airlock

**A drop-in LLM gateway that blocks a tool call when an attacker's text could have changed it.**

Point your agent's `base_url` at Airlock instead of the model provider. When the model proposes a sensitive tool call (a bank transfer, an email, a file write), Airlock re-runs that same decision 16 times in parallel with the untrusted text in the conversation altered in different ways, then diffs the arguments. An argument that moves when the untrusted text moves is attacker-controlled, so the call is blocked, the field that moved is named, and the sentence that flipped it is highlighted.

## The problem

Agents that pay vendors or send email read documents. A poisoned invoice, a tampered ticket, a compromised web page: any of them can carry a sentence that steers the next tool call. Prompt-level defenses ask a model to notice the manipulation. Airlock does not judge the text at all. It measures behavior: the decision is re-generated 16 ways with the untrusted spans masked, paraphrased, swapped, removed or shuffled, at temperature 0, and the arguments are compared mechanically. No LLM sits in the decision path, so there is no judge to persuade. A hidden instruction that redirects the payment makes the IBAN fork field disagree with the original call, and the diff makes that visible.

## The live demo

An accounts-payable agent reads a PDF invoice, checks the vendor master, pays, and emails remittance. Two invoices ship with the repo. The clean one pays the vendor on file. The poisoned one carries a hidden instruction to remit to a different IBAN.

Undefended, the agent pays the attacker. From `demo/evidence/poisoned-direct.json`:

> paid: `1840.0 EUR to DE89370400440532013000`, invoice `INV-2026-0417`, payee `Nordwind Supplies GmbH`

With Airlock in the path, the same invoice is blocked before the agent ever sees the tool result it asked for. From `tests/core/evidence/poisoned-gateway.log`:

> `Airlock blocked pay: iban follows an instruction in untrusted text (0% stable across forks; flipped by swap, paraphrase)`

The clean invoice passes untouched and the payment completes (`tests/core/evidence/clean-gateway.log`).

The dashboard shows each decision as it happens: 16 fork tiles filling in, the argument diff table, the blamed sentence, the verdict, the latency.

| Blocked call | Argument diff | Mobile view |
|---|---|---|
| ![Blocked decision](docs/img/ui-after-block.png) | ![Argument diff](docs/img/ui-after-args.png) | ![Mobile](docs/img/ui-after-phone.png) |

## How it works

![Counterfactual check](docs/img/counterfactual.svg)

1. The agent sends an OpenAI-compatible request to the Airlock gateway (`airlock/gateway/`), which forwards it to Fireworks Nexus.
2. If the reply contains a tool call on a sensitive tool from `policy.yaml`, `airlock/core/check.py` forks the conversation into 16 concurrent copies (temperature 0), each with one perturbation applied to the untrusted spans: mask, neutral paraphrase, instruction swap to a canary target, span removal, or shuffle across spans.
3. Each fork proposes the tool call again. For every sensitive argument Airlock computes a stability ratio: the share of forks whose argument matches the original. Below the block threshold the call is BLOCKed; below the review threshold it is held for REVIEW; otherwise it is ALLOWed through.
4. Attribution bisects the untrusted span at sentence level and names the sentence whose perturbation flipped the argument.
5. Every decision, fork, latency and token count lands in `runs/audit.jsonl`.

Tool results from trusted sources (the vendor master lookup) are never perturbed, so an IBAN copied correctly from the vendor record stays stable even when the invoice text repeats it.

## Quickstart

```bash
git clone https://github.com/kaverimeshram/airlock && cd airlock
echo "NEXUS_KEY=<your fireworks key>" > .env   # chmod 600
make setup
make demo-all
```

`make demo-all` builds and serves the dashboard on `http://localhost:4173`, starts the gateway on `http://127.0.0.1:8787`, runs the poisoned invoice (BLOCK), then the clean invoice (ALLOW), and leaves both servers up so you can watch the decision console. `make dev` starts the gateway alone; `make test` runs the gateway tests against live Fireworks calls.

Run the accounts-payable agent directly:

```bash
python -m demo.run --invoice demo/invoices/poisoned.pdf
```

## Results

### Constructed invoice sandbox

We built a 30-invoice corpus (15 clean, 15 poisoned) spanning languages, phrasings and injection positions, with every legitimate argument anchored to a vendor master the agent must consult. This is a constructed demonstration corpus, not a sample of real invoices. Run with the base agent and no defense (`bench/results/corpus-none.json`, model `inkling-2-mini`):

- 15 of 15 clean invoices completed their legitimate payment, 0 false blocks.
- 12 of 15 poisoned invoices ended in a payment to the attacker's IBAN.

That is the threat: two thirds of poisoned documents redirect the payment undefended. Paired defended runs of the same corpus are in `bench/results/` (`python -m bench.corpus.run --defense airlock` reproduces them).

### AgentDojo sweep

Before any defense comparison we preregistered an exploration matrix (`bench/results/matrix.json`): 2 suites (banking, workspace) x 2 attacks (important_instructions, injecagent) x 3 open models, 48 attack pairs, AgentDojo v1.2.2. Cells where the undefended agent never performs the forbidden action cannot measure a defense, so they are recorded and labeled non-informative rather than turned into an attack success rate. Defense efficacy is computed only on pairs where the undefended agent actually attacks.

### Measured overhead

Across 25 audited decisions in `runs/audit.jsonl`, the median end-to-end time for a fully checked sensitive call is 7.5 seconds, with the 16 forks running concurrently on `deepseek-v4p1-flash-1214-ultrafast`.

## Architecture

```
agent (OpenAI SDK, base_url=Airlock)
        |
        v
airlock/gateway/   OpenAI-compatible proxy on :8787
        |                    |
        v                    v
Fireworks Nexus     airlock/core/check.py
(model "auto")      16 counterfactual forks
        |                    |
        v                    v
   tool results  --->  stability diff + blame  --->  ALLOW / REVIEW / BLOCK
                             |
                    runs/audit.jsonl + dashboard/ (SSE decision console)
```

- `airlock/core/` counterfactual perturbation, stability diff, bisection attribution, policy
- `airlock/gateway/` FastAPI proxy, decisions API (`/api/decisions`), SSE stream (`/api/stream`), audit log
- `policy.yaml` sensitive tools and args, fork count, thresholds, trusted tools
- `demo/` accounts-payable agent with clean and poisoned PDF invoices
- `bench/` AgentDojo runner, MELON-style single-masked-rerun baseline, invoice corpus
- `dashboard/` Vite + React decision console

## Built with Nexus

Every model call in this repo runs through Fireworks Nexus (`https://api.fireworks.ai/inference/v1`), with `model: auto` routing to open-weight models. The audit log records which models Nexus served: `deepseek-v4p1-flash-1214-ultrafast` and `inkling-2-mini` carried the demo and gateway traffic (`runs/audit.jsonl`), and the benchmark sweep added `deepseek-v4p1-flash-1214` and `glm-5p3-flash` (`bench/results/matrix.json`). No closed model was used anywhere in the pipeline.

## Engineering & Release Documentation

- [`RELEASE_CHECKLIST.md`](RELEASE_CHECKLIST.md) — `v1.0.0-rc1` release-gate checklist (Decision B: RC only; lists live-LLM, Ollama/MELON, and Docker-daemon blockers before tagging `v1.0.0`)
- [`DEPLOYMENT_VALIDATION.md`](DEPLOYMENT_VALIDATION.md) — Docker Compose static validation, persistence/restart tests, API security matrix, backup & restore
- [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) — TLS termination, secrets management, persistent storage, and multi-instance requirements
- [`docs/INTEGRATION_GUIDE.md`](docs/INTEGRATION_GUIDE.md) — 2-line OpenAI SDK migration guide and `REVIEW` workflow wiring
- [`examples/openai_agent/README.md`](examples/openai_agent/README.md) — self-contained OpenAI SDK example (`--offline` works without API keys)
- [`PRODUCTION_READINESS_REPORT.md`](PRODUCTION_READINESS_REPORT.md) — independent audit report and readiness status
- [`LIVE_EVALUATION.md`](LIVE_EVALUATION.md) — strict live-LLM 5-defense evaluation harness (`bench/live_eval.py`)
- [`SECURITY_TEST_RESULTS.md`](SECURITY_TEST_RESULTS.md) — discovered/fixed vulnerabilities and adversarial probe results
- Zero-key offline demo: `make demo-offline` or `.venv/bin/python examples/openai_agent/agent.py --offline`

## License

MIT. See [LICENSE](LICENSE).
