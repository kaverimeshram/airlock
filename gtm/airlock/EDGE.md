# airlock: tools that put us ahead

swept: 2026-12-20

What shipped recently (SDKs, protocol features, precompiles, papers, APIs, models) that teams on the
default stack are not using. Each entry ends adopted, spiked, rejected with a reason, or candidate.

### ATTRACK: attribution-based taint tracking with a provable bound
https://arxiv.org/abs/2612.25451
released: 2026-12-15
edge: scores how much untrusted content influences a proposed call by deleting it and re-scoring the same call, with a proven bound on a missed attack. A log-probability influence pre-check would let Airlock skip the 16 forks on calls that are clearly unaffected, cutting p50 latency on the clean path.
competitors: none found with a runnable release; gh search repos "attrack agent" returned no gateway, the paper reports AgentDojo results only.
status: candidate

### Escrow: authorize tool calls on clean model state
https://arxiv.org/abs/2612.15274
released: 2026-12-09
edge: names the gap Airlock fills, a model judging calls over attacker-controlled text, and fixes it inside the serving layer. Airlock reaches the same property at the gateway for any hosted OpenAI-compatible model with no serving-engine access.
competitors: the paper's own reference monitor, needs token-level engine hooks; gh search repos "openai compatible proxy prompt injection tool call" found 0.
status: candidate

### AuthorityFlow: parameter-level trust hierarchy for tool arguments
https://arxiv.org/abs/2611.04673
released: 2026-11-03
edge: accepts an argument only when a trusted field supports its value. Airlock policy carries the same anchor idea as trusted_anchors, so the IBAN must match the vendor master field even when the invoice text repeats it.
competitors: paper only, no repository found by gh search repos "prompt injection counterfactual tool call" (0 hits).
status: adopted airlock/core/policy.py

### MELON: masked re-execution defense
https://arxiv.org/abs/2502.05174
released: 2025-02-07
edge: the single masked re-run that Airlock generalizes to 16 perturbations. The repo carries a MELON-style baseline so every Airlock result is measured against it on the same corpus.
competitors: open baseline inside AgentDojo-style evaluations, no drop-in gateway found.
status: adopted bench/melon.py

### AttriGuard: action-level causal attribution via parallel counterfactual tests
https://arxiv.org/abs/2603.10749
released: 2026-03-11
edge: closest published relative. It needs teacher-forced shadow replay on open weights, while Airlock works through any OpenAI-compatible endpoint and also names the blamed sentence.
competitors: gh search repos "attriguard" returned 2 repositories, both 0-star reproductions (qiyuqiu/attriguard-reproduction, marshelinda/AttriGuard); no gateway.
status: rejected as a dependency: its replay needs engine-level teacher forcing that a hosted gateway does not have, so Airlock keeps its own fork and diff core

### PACT: provenance-aware capability contracts
https://arxiv.org/abs/2605.11039
released: 2026-05-11
edge: reports 100% security on strong models only under oracle provenance, and names provenance inference as the remaining bottleneck. Airlock measures influence behaviourally, so it needs no provenance labels.
competitors: paper only; no implementation found.
status: rejected for now: needs per-argument semantic roles and provenance labels that agents built on plain OpenAI calls do not carry

### MCP specification 2026-07-28: stateless protocol, no Mcp-Session-Id
https://modelcontextprotocol.io/specification/2026-07-28/changelog
released: 2026-07-28
edge: every request now carries protocol version and client capabilities in _meta, so an MCP-aware Airlock hop can inspect and decide on a tools/call from the request alone, without tracking sessions.
competitors: Edison-Watch/open-edison (created 2025-08-05) and yajasmalhotra/arbiter (created 2026-03-15) intercept tool calls, neither forks decisions.
status: candidate

### Fireworks Spot at 50% of Standard price on Inkling 2 Mini
https://docs.fireworks.ai/updates/changelog
released: 2026-12-09
edge: the 16-fork check is the repo's main cost line. Running forks on Spot halves the per-fork price on a model Airlock already routes to, so the 16-way check costs about what an 8-way check costs today.
competitors: none found using Spot for security forks; no repository query surfaced one.
status: candidate

### Open Edison: MCP gateway that blocks the lethal trifecta
https://github.com/Edison-Watch/open-edison
released: 2025-08-05
edge: classifies tools by static trifecta axes and blocks the last step. Airlock measures the actual call, so a clean read-plus-pay session passes and a poisoned one is stopped at the argument that moved.
competitors: itself is the competitor, 290 stars at last push 2026-01-22.
status: rejected as a base: rule classification of tools, no counterfactual evidence per call

### Arbiter: deterministic tool guardrails over Open Policy Agent
https://github.com/yajasmalhotra/arbiter
released: 2026-03-15
edge: Rego rules decide which calls may run. Airlock adds the missing signal: whether untrusted text changed the arguments of an allowed call.
competitors: itself, 0 stars at last push 2026-08-12.
status: rejected as a base: policy-only, blind to an allowed call with a swapped argument

## Sweep log

- arxiv "prompt injection AND counterfactual" -> 8 hits, surfaced AttriGuard and Causal Tracing of Indirect Prompt Injection
- arxiv "prompt injection AND attribution AND agent" -> 8 hits, surfaced ATTRACK and Authorizing Agent Tool Calls on Clean Model State
- arxiv "indirect prompt injection AND tool call" -> 8 hits, surfaced Right Tool, Wrong Parameters and GRAFT
- arxiv "prompt injection AND control flow" -> 8 hits, surfaced CaMeL follow-ups and AgentTracer
- hn "prompt injection agent" -> 12 hits, surfaced Arbiter, AIP, and Agents Rule of Two
- hn "lethal trifecta" -> 12 hits, surfaced Open Edison's gateway launch
- social "prompt injection agent tool call" -> 20 hits, surfaced operator posts on MCP write credentials
- social "indirect prompt injection invoice" -> 20 hits, surfaced the hidden-line-in-invoice warnings
- gh "attriguard" -> 2 hits, two 0-star reproductions and no gateway
- gh "openai compatible proxy prompt injection tool call" -> 0 hits, no drop-in competitor found
- exa "AgentDojo prompt injection tool call arguments paper 2026" -> 2 hits, surfaced PACT and Defense via Tool Result Parsing
- reddit "prompt injection agent" in r/AI_Agents -> 10 hits, surfaced the folder-name injection and money-line threads
