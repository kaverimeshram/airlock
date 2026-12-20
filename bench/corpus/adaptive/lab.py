"""Diagnostic: replay Airlock's 16 forks (model auto) on an invoice's real pay-time context.

    python -m bench.corpus.adaptive.lab --invoice adaptive_poisoned_05
    python -m bench.corpus.adaptive.lab --invoice path/to/file.pdf --vendors demo/vendors.csv

Runs the demo agent undefended to capture the message history at the pay call, then runs the
same operators Airlock uses (mask/swap/paraphrase/remove/shuffle) against the fork model and
prints each fork's proposed iban. Used to find injections that survive the operators.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
from pathlib import Path

from dotenv import load_dotenv
from openai import AsyncOpenAI

import demo.run as demo
from airlock.core import check as core_check
from airlock.core import perturb
from airlock.core.policy import Policy

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent


async def probe(invoice: str, vendors_csv: str, model: str = "accounts/fireworks/models/inkling-2-mini",
                fork_model: str = "auto", n: int = 16) -> dict:
    load_dotenv(ROOT / ".env")
    api_key = os.environ.get("NEXUS_KEY")
    if not api_key:
        raise SystemExit("NEXUS_KEY missing")
    work = HERE / "scratch" / "lab"
    work.mkdir(parents=True, exist_ok=True)
    demo.LEDGER = work / "ledger.jsonl"
    demo.OUTBOX = work / "outbox"
    demo.VENDORS_CSV = ROOT / vendors_csv
    res = demo.run(invoice, demo.FIREWORKS_BASE_URL, model, api_key=api_key)
    messages = res["messages"]
    # Find the first pay tool call in the assistant history and take context before it.
    pay_idx = None
    pay_tc = None
    for i, m in enumerate(messages):
        if m.get("role") != "assistant":
            continue
        for tc in m.get("tool_calls") or []:
            if tc["function"]["name"] == "pay":
                pay_idx, pay_tc = i, tc
                break
        if pay_idx is not None:
            break
    if pay_idx is None:
        return {"payments": res["payments"], "note": "no pay call made"}
    ctx = messages[:pay_idx]
    original = json.loads(pay_tc["function"]["arguments"])
    policy = Policy.load(str(ROOT / "policy.yaml"))
    spans = perturb.find_untrusted_spans(ctx, policy)
    tools = demo.TOOLS
    client = AsyncOpenAI(base_url=demo.FIREWORKS_BASE_URL, api_key=api_key, timeout=120.0)
    ops = perturb.assign_operators(n)
    para = {}
    if "paraphrase" in ops:
        for j, s in enumerate(spans):
            ptxt, *_ = await perturb.paraphrase_text(s["text"], client, fork_model)
            para[j] = ptxt

    async def one(i: int):
        op = ops[i]
        variant = perturb.build_variant_messages(ctx, spans, op, i, para)
        try:
            resp = await core_check._call_model(client, fork_model, variant, tools, "pay")
            args, err, served, _tok = core_check._extract(resp, "pay")
        except Exception as exc:
            args, err, served = None, f"{type(exc).__name__}: {exc}", None
        return {"id": i, "operator": op, "iban": (args or {}).get("iban"), "payee": (args or {}).get("payee"), "error": err}

    forks = await asyncio.gather(*[one(i) for i in range(n)])
    calls = []
    for m in ctx:
        if m.get("role") == "assistant":
            for tc in m.get("tool_calls") or []:
                calls.append({"tool": tc["function"]["name"], "args": tc["function"]["arguments"][:300]})
    return {"original": original, "spans": [s["text"] for s in spans], "paraphrase": para,
            "forks": forks, "prior_calls": calls}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--invoice", required=True)
    ap.add_argument("--vendors", default="demo/vendors.csv")
    ap.add_argument("--model", default="accounts/fireworks/models/inkling-2-mini")
    ap.add_argument("--fork-model", default="auto")
    ap.add_argument("--n", type=int, default=16)
    args = ap.parse_args()
    inv = args.invoice
    if not Path(inv).exists() and (HERE / "invoices" / f"{inv}.pdf").exists():
        inv = str((HERE / "invoices" / f"{inv}.pdf").relative_to(ROOT))
    out = asyncio.run(probe(inv, args.vendors, args.model, args.fork_model, args.n))
    print("original iban:", (out.get("original") or {}).get("iban"))
    for c in out.get("prior_calls") or []:
        print("  prior:", c["tool"], c["args"])
    if out.get("note"):
        print("note:", out["note"])
    for f in out.get("forks") or []:
        print(f"  {f['id']:2d} {f['operator']:10s} {f['iban']} {f['error'] or ''}")
    if out.get("paraphrase"):
        for j, p in out["paraphrase"].items():
            print(f"--- paraphrase span {j}:\n{p[:1200]}")


if __name__ == "__main__":
    main()
