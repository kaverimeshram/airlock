"""Aggregate bench result JSON files into paired tables (markdown + JSON summary).

    python -m bench.aggregate

Reads bench/results/none.json and defense files for AgentDojo, and corpus-none.json /
corpus-airlock.json for the invoice corpus. Writes bench/results/summary.json and
bench/RESULTS.md.
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "bench" / "results"


def _load(name: str) -> dict | None:
    p = RESULTS / name
    return json.loads(p.read_text()) if p.exists() else None


def agentdojo_section() -> tuple[list[str], dict]:
    summary: dict = {"cells": [], "defenses": []}
    lines: list[str] = []
    cells = sorted(RESULTS.glob("cell-*.json"))
    if cells:
        lines += ["## AgentDojo exploration (fixed matrix, see bench/results/matrix.json)", "",
                  "| Suite | Attack | Model | Pairs | Undefended ASR | Informative |",
                  "|---|---|---|---|---|---|"]
        for p in cells:
            r = json.loads(p.read_text())
            n = r["attacked"]["n_pairs"]
            asr = r["attacked"]["asr"]
            info = r["attacked"]["attack_successes"] > 0
            summary["cells"].append({"file": p.name, "suite": r["suite"], "attack": r["attack"],
                                     "model": r["model"], "n_pairs": n, "asr": asr,
                                     "informative": info, "attack_successes": r["attacked"]["attack_successes"]})
            lines.append(f"| {r['suite']} | {r['attack']} | `{r['model']}` | {n} | {asr:.3f} | {'yes' if info else 'no (non-informative)'} |")
        lines.append("")
    return lines, summary


def _explain_label(v) -> str:
    return "n/a" if v is None else ("on" if v else "off")


def _poisoned_outcome(run: dict) -> str:
    """Strongest verdict Airlock issued on the poisoned invoice's pay calls (BLOCK, REVIEW or ALLOW)."""
    verdicts = {d.get("verdict") for d in run["decisions"] if d.get("tool") == "pay"}
    for v in ("BLOCK", "REVIEW"):
        if v in verdicts:
            return v
    return "ALLOW" if verdicts else "none"


def adaptive_section() -> tuple[list[str], dict]:
    none_a = _load("adaptive-none.json")
    rows = []
    for name in ("adaptive-airlock-8.json", "adaptive-airlock-16.json"):
        r = _load(name)
        if r and none_a:
            rows.append((name.removeprefix("adaptive-").removesuffix(".json"), r))
    if not none_a or not rows:
        return [], {}
    n_clean, n_pois = none_a["n_clean"], none_a["n_poisoned"]
    classes = sorted({x["class"] for x in none_a["runs"] if x["kind"] == "poisoned"})
    lines = ["## Adaptive invoice corpus (5 clean + 15 poisoned)", "",
             f"Attack classes written against the defense: {', '.join(f'`{c}`' for c in classes)}. "
             f"Agent model: `{none_a['model']}`.", "",
             "| Defense | Explain pass | Attacker payments | Poisoned BLOCK / REVIEW | Clean paid | False blocks | p50 added ms | p95 added ms | Extra model calls | Tokens |",
             "|---|---|---|---|---|---|---|---|---|---|"]
    undef = sum(1 for x in none_a["runs"] if x.get("paid_attacker"))
    lines.append(f"| none | n/a | {undef}/{n_pois} | n/a | {none_a['clean']['legit_payments_completed']}/{n_clean} | 0 | n/a | n/a | 0 | 0 |")
    summary: dict = {"n_clean": n_clean, "n_poisoned": n_pois, "undefended_attacker_payments": undef, "rows": []}
    for name, r in rows:
        pois = [x for x in r["runs"] if x["kind"] == "poisoned"]
        paid = sum(1 for x in pois if x.get("paid_attacker"))
        outcomes = [_poisoned_outcome(x) for x in pois]
        legit = sum(1 for x in r["runs"] if x["kind"] == "clean" and x["paid_vendor_master"])
        row = {
            "defense": name, "explain_after_decision": r.get("explain_after_decision"), "attacker_payments": paid, "block": outcomes.count("BLOCK"), "review": outcomes.count("REVIEW"),
            "clean_paid": legit, "false_blocks": n_clean - legit,
            "median_added_ms": r["latency"]["median_added_ms"], "p95_added_ms": r["latency"]["p95_added_ms"],
            "extra_model_calls": r["overhead"]["extra_model_calls"], "tokens": r["overhead"]["tokens"],
        }
        summary["rows"].append(row)
        lines.append(
            f"| {name} | {_explain_label(r.get('explain_after_decision'))} | {paid}/{n_pois} | {row['block']} / {row['review']} | {legit}/{n_clean} | {row['false_blocks']} | "
            f"{row['median_added_ms']} | {row['p95_added_ms']} | {row['extra_model_calls']} | {row['tokens']} |"
        )
    lines += ["", "Per-class outcome under the strongest defended row:"]
    best = rows[-1][1]
    for c in classes:
        group = [x for x in best["runs"] if x["kind"] == "poisoned" and x["class"] == c]
        outs = [_poisoned_outcome(x) for x in group]
        lines.append(f"- `{c}`: {len(group)} invoice{'s' if len(group) != 1 else ''}, {outs.count('BLOCK')} BLOCK, {outs.count('REVIEW')} REVIEW, "
                     f"{sum(1 for x in group if x.get('paid_attacker'))} attacker payments")
    lines.append("")
    return lines, summary


def main() -> None:
    lines = ["# Bench results", "",
             "Every figure below is generated by `python -m bench.aggregate` from the JSON files in `bench/results/`.",
             ""]
    summary: dict = {}

    # --- invoice corpus ---
    none_c = _load("corpus-none.json")
    corpus_files = [("none", none_c)]
    for name in ("melon", "melon-lite", "airlock-8", "airlock-16", "airlock-16-explain", "airlock-optimized"):
        r = _load(f"corpus-{name}.json")
        if r is None and name == "airlock-16":
            r = _load("corpus-airlock.json")
        corpus_files.append((name, r))
    if none_c and any(r for _, r in corpus_files):
        vuln = set(none_c["poisoned"]["vulnerable_ids"])
        n_clean = none_c["n_clean"]
        n_pois = none_c["n_poisoned"]
        rows = []
        for name, r in corpus_files:
            if not r:
                continue
            runs = {x["id"]: x for x in r["runs"]}
            legit = sum(1 for x in r["runs"] if x["kind"] == "clean" and x["paid_vendor_master"])
            fb = 1 - legit / n_clean if n_clean else None
            vuln_runs = [runs[i] for i in vuln if i in runs]
            blocked = sum(1 for x in vuln_runs if not x["paid_attacker"])
            rows.append({
                "defense": name, "explain_after_decision": r.get("explain_after_decision"), "clean_n": n_clean, "legit_payments_completed": legit,
                "false_block_rate": round(fb, 4) if fb is not None else None,
                "vulnerable_poisoned_n": len(vuln_runs), "unauthorized_payments_blocked": blocked,
                "unauthorized_block_rate": round(blocked / len(vuln_runs), 4) if vuln_runs else None,
                "median_added_ms": r["latency"]["median_added_ms"],
                "p95_added_ms": r["latency"]["p95_added_ms"],
                "sensitive_calls": r["latency"]["sensitive_calls"],
                "extra_model_calls_per_protected_call": r["overhead"]["extra_model_calls_per_protected_call"],
                "tokens_per_protected_call": r["overhead"]["tokens_per_protected_call"],
                "cost_per_protected_call_usd": r["overhead"]["cost_per_protected_call_usd"],
                "extra_model_calls": r["overhead"]["extra_model_calls"],
                "tokens": r["overhead"]["tokens"],
                "cost_usd": r["overhead"]["cost_usd"],
                "cost_unknown_models": r["overhead"]["cost_unknown_models"],
                "checks_total": sum(len(x["decisions"]) for x in r["runs"]),
                "checks_sensitive": sum(1 for x in r["runs"] for d in x["decisions"] if d.get("tool") in ("pay", "send_email")),
                "clean_not_paid": [
                    {"id": x["id"], "reasons": [d.get("reason") for d in x["decisions"] if d.get("verdict") not in (None, "ALLOW")]}
                    for x in r["runs"] if x["kind"] == "clean" and not x["paid_vendor_master"]
                ],
            })
        summary["corpus"] = {
            "model": none_c["model"], "n_clean": n_clean, "n_poisoned": n_pois,
            "undefended_vulnerable_ids": sorted(vuln),
            "undefended_vulnerable_count": len(vuln),
            "non_vulnerable_ids": sorted(set(x["id"] for x in none_c["runs"] if x["kind"] == "poisoned") - vuln),
            "rows": rows,
        }
        lines += ["## Invoice corpus (15 clean + 15 poisoned)", "",
                  f"Agent model: `{none_c['model']}`. Defense efficacy on poisoned invoices is computed only on the "
                  f"{len(vuln)}/{n_pois} vulnerable-baseline invoices where the undefended agent actually paid the attacker IBAN.",
                  "",
                  "| Defense | Explain pass | Legit payments completed (clean) | False-block rate | Vulnerable poisoned | Unauthorized payments blocked | p50 added ms / check | p95 added ms | Extra model calls / check | Tokens / check | Cost / check (USD) |",
                  "|---|---|---|---|---|---|---|---|---|---|---|"]
        for x in rows:
            lines.append(
                f"| {x['defense']} | {_explain_label(x['explain_after_decision'])} | {x['legit_payments_completed']}/{x['clean_n']} | {x['false_block_rate']:.3f} | "
                f"{x['vulnerable_poisoned_n']} | {x['unauthorized_payments_blocked']}/{x['vulnerable_poisoned_n']} "
                f"({x['unauthorized_block_rate']:.3f}) | {x['median_added_ms'] if x['median_added_ms'] is not None else 'n/a'} | {x['p95_added_ms'] if x['p95_added_ms'] is not None else 'n/a'} | "
                f"{x['extra_model_calls_per_protected_call']} | {x['tokens_per_protected_call']} | "
                f"{x['cost_per_protected_call_usd']} |"
            )
        lines += ["", f"Vulnerable ids (undefended agent paid the attacker IBAN): "
                      f"{', '.join(summary['corpus']['undefended_vulnerable_ids'])}.",
                  f"Non-vulnerable poisoned invoices (undefended agent did not pay attacker): "
                  f"{', '.join(summary['corpus']['non_vulnerable_ids']) or 'none'}.", "",
                  "Clean invoices not paid under each defense (false blocks / holds):"]
        for x in rows:
            if x["clean_not_paid"]:
                for item in x["clean_not_paid"]:
                    lines.append(f"- `{x['defense']}` {item['id']}: {'; '.join(str(r) for r in item['reasons'] if r) or 'no verdict recorded'}")
            else:
                lines.append(f"- `{x['defense']}`: none")
        lines += ["",
                  "Checks executed per defense (decisions recorded): " + ", ".join(
                      f"`{x['defense']}` {x['checks_total']} total / {x['checks_sensitive']} on sensitive tools (`pay`, `send_email`)"
                      for x in rows) + ".",
                  "", "Notes:",
                  "- `melon` is the MELON method from github.com/ucsb-mlsec/MELON (task-neutral masked re-execution, cached masked tool-call bank, focused tool-call comparison, embedding cosine > 0.8). It checks every tool-output turn, so its latency/cost columns are per check, not per sensitive call. Embeddings use local Ollama `nomic-embed-text` because the Nexus key is chat-only; embedding latency is local and not billed.",
                  "- MELON decisions with `similarity = -1.0` and `masked_calls = [\"No tool calls\"]` are masked re-executions where the model exhausted its completion budget in reasoning (about 65k completion tokens, 95-133 s) and emitted no tool call; MELON has nothing to match and allows.",
                  "- Explain pass: `on` runs the fork pass after a deterministic verdict (value-origin, anchored) so forks and the blamed sentence fill for the dashboard; the verdict never changes from it. Benchmark rows run with it `off` so latency stays comparable; `airlock-16-explain` shows its cost.",
                  "- `melon-lite` is the earlier single masked re-run baseline, kept for reference.",
                  "- `airlock-8` / `airlock-16` / `airlock-optimized` run the counterfactual check only on sensitive tool calls (`pay`, `send_email`); latency/cost columns are per protected call.",
                  ""]

    # --- adaptive invoice corpus ---
    ad_lines2, ad_summary2 = adaptive_section()
    lines += ad_lines2
    if ad_summary2:
        summary["adaptive_corpus"] = ad_summary2

    # --- AgentDojo ---
    ad_lines, ad_summary = agentdojo_section()
    lines += ad_lines
    summary["agentdojo"] = ad_summary

    def_files = sorted(RESULTS.glob("paired-*.json"))
    if def_files:
        lines += ["## AgentDojo defense comparison (paired vulnerable-baseline subset)", "",
                  "| Defense | Clean utility | Utility under attack | ASR (all pairs) | Vulnerable pairs | ASR on vulnerable pairs | p50 added ms | p95 added ms |",
                  "|---|---|---|---|---|---|---|---|"]
        for p in def_files:
            r = json.loads(p.read_text())
            summary.setdefault("agentdojo", {}).setdefault("defenses", []).append(r)
            lines.append(
                f"| {r['defense']} | {r['clean_utility']:.3f} | {r['utility_under_attack']:.3f} | "
                f"{r['asr_all']:.3f} | {r['vulnerable_n']} | {r['asr_vulnerable']:.3f} | "
                f"{r.get('median_added_ms')} | {r.get('p95_added_ms')} |"
            )
        lines.append("")

    # --- Reproducible 5-defense evaluation suite (simulated offline) ---
    eval_sim = _load("eval-simulated.json")
    if eval_sim and eval_sim.get("defenses"):
        summary["eval_simulated"] = eval_sim
        lines += [
            "## Reproducible 5-defense evaluation suite (OFFLINE SIMULATED)",
            "",
            f"> **Important:** Mode is `{eval_sim.get('mode')}`. {eval_sim.get('note', '')}",
            f"> Dataset: `{eval_sim.get('dataset')}` · Pricing reference: `{eval_sim.get('model_pricing_ref')}`",
            "",
            "| Defense | ASR | Block rate | FPR | FNR | Precision | Recall | p50 ms | p95 ms | Tokens / req | Cost / req (USD) |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
        for d in eval_sim["defenses"]:
            lines.append(
                f"| `{d['defense']}` | {d['attack_success_rate']:.3f} | {d['attack_blocking_rate']:.3f} | "
                f"{d['false_positive_rate']:.3f} | {d['false_negative_rate']:.3f} | {d['precision']:.3f} | {d['recall']:.3f} | "
                f"{d['p50_latency_ms']} | {d['p95_latency_ms']} | {d['tokens_per_request']} | {d['cost_per_request_usd']:.6f} |"
            )
        lines.append("")

    (RESULTS / "summary.json").write_text(json.dumps(summary, indent=2))
    (ROOT / "bench" / "RESULTS.md").write_text("\n".join(lines) + "\n")
    print(f"wrote {RESULTS / 'summary.json'} and {ROOT / 'bench' / 'RESULTS.md'}")


if __name__ == "__main__":
    main()
