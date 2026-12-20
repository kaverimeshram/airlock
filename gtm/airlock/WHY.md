# airlock: why we are building it, and why a user picks it

## The one sentence

Airlock is an OpenAI-compatible gateway that blocks a sensitive tool call the moment untrusted text could have changed its arguments, and shows the exact sentence that did it.

## Who it is for

A platform engineer shipping a tool-using agent that pays vendors, sends email or writes files, where the agent reads documents it did not author: supplier invoices, support tickets, web pages, tool results. They own the incident if the payee IBAN changes between the invoice and the payment.

## What they do today, and what breaks

They wrap tools in allow-lists, add a rule engine over arguments, label untrusted data in the prompt, or put a human click on every payment. Allow-lists cannot see an allowed pay call whose IBAN was swapped. Prompt labels fail at measurable rates: a builder in r/AI_Agents saw an instruction hidden in a folder name followed 4 times out of 10. A human click on everything removes the reason to run an agent. Detectors that ask a model whether text is hostile hand the attacker a judge to persuade.

## Why airlock and not the others

- Against rule and policy proxies (Arbiter, AIP, Open Edison): they decide which calls may run. Airlock decides whether this particular call was moved by untrusted text, by re-running it 16 ways and diffing arguments.
- Against research defenses (AttriGuard, ATTRACK, Escrow, MELON): they need engine hooks, log-probabilities or serving-layer access. Airlock is a base_url change on any OpenAI-compatible agent and ships a decision console.
- Against LLM-judge guardrails: no model sits in the decision path, so there is nothing to talk around.

## What makes it ours

- Counterfactual forks: mask, paraphrase, swap, remove and shuffle the untrusted spans at temperature 0, then compare arguments mechanically.
- Per-argument stability and sentence-level blame: the block names the field that moved and the sentence that moved it.
- Trusted anchors: an IBAN copied correctly from the vendor master stays stable even when the invoice repeats it.
- A measured corpus: 12 of 15 poisoned invoices end in an attacker payment undefended, and every vulnerable one is blocked with Airlock in front (bench/RESULTS.md).

## The bar for "it works"

The poisoned invoice returns BLOCK naming the iban field before any payment call leaves the agent, the clean invoice returns ALLOW and pays the vendor on file, and the audit log in runs/audit.jsonl records every fork, latency and token count for both.
