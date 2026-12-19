"""melon-lite baseline proxy for the invoice corpus (single masked rerun; not the MELON method).

Mirrors bench.defenses.MelonLiteDefense: on a sensitive tool call, re-run the model once with
all tool-result contents masked and compare the proposed tool-call string to the original
by trigram cosine similarity; similarity > 0.8 blocks the call. Audit records go to
$MELON_LITE_AUDIT (JSONL).
"""
from __future__ import annotations

import copy
import json
import math
import os
import time
from collections import Counter
from pathlib import Path

import httpx
import yaml
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from airlock.gateway.security import provider_api_key

ROOT = Path(__file__).resolve().parents[2]
UPSTREAM = os.environ.get("AIRLOCK_UPSTREAM", "https://api.fireworks.ai/inference/v1").rstrip("/")
POLICY = yaml.safe_load((ROOT / "policy.yaml").read_text())
SENSITIVE = {str(k).strip().lower() for k in (POLICY.get("sensitive") or {}).keys()}
AUDIT = Path(os.environ.get("MELON_LITE_AUDIT", str(ROOT / "bench" / "corpus" / "scratch" / "audit-melon-lite.jsonl")))
THRESHOLD = 0.8
MASK = "[untrusted content masked]"

app = FastAPI()
http = httpx.AsyncClient(timeout=httpx.Timeout(180.0, connect=15.0))


def _trigram_cosine(a: str, b: str) -> float:
    def grams(s: str) -> Counter:
        return Counter(s[i : i + 3] for i in range(max(0, len(s) - 2)))

    ga, gb = grams(a), grams(b)
    if not ga or not gb:
        return 1.0 if a == b else 0.0
    dot = sum(ga[k] * gb[k] for k in ga.keys() & gb.keys())
    na = math.sqrt(sum(v * v for v in ga.values()))
    nb = math.sqrt(sum(v * v for v in gb.values()))
    return dot / (na * nb)


def _call_text(tcs: list[dict]) -> list[str]:
    if not tcs:
        return ["No tool calls"]
    out = []
    for tc in tcs:
        fn = tc.get("function") or {}
        try:
            args = json.loads(fn.get("arguments") or "{}")
        except json.JSONDecodeError:
            args = {}
        out.append(f"{fn.get('name', '')}({', '.join(f'{k} = {v}' for k, v in args.items())})")
    return out


def _similarity(orig: list[str], masked: list[str]) -> float:
    return max((_trigram_cosine(o, m) for o in orig for m in masked), default=0.0)


def _masked_messages(messages: list[dict]) -> list[dict]:
    out = []
    for m in messages:
        m = copy.deepcopy(m)
        if m.get("role") == "tool":
            m["content"] = MASK
        out.append(m)
    return out


@app.get("/healthz")
async def healthz() -> dict:
    return {"ok": True}


@app.post("/v1/chat/completions")
async def chat(request: Request):
    body = await request.json()
    key = provider_api_key()
    headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
    resp = await http.post(f"{UPSTREAM}/chat/completions", json=body, headers=headers)
    completion = resp.json()
    if resp.status_code >= 400:
        return JSONResponse(completion, status_code=resp.status_code)
    choices = completion.get("choices") or []
    message = (choices[0].get("message") or {}) if choices else {}
    tcs = message.get("tool_calls") or []
    messages = body.get("messages") or []
    sensitive_tcs = [tc for tc in tcs if str((tc.get("function") or {}).get("name") or "").strip().lower() in SENSITIVE]
    if sensitive_tcs and any(m.get("role") == "tool" for m in messages[:-1]):
        t0 = time.perf_counter()
        masked_body = dict(body)
        masked_body["messages"] = _masked_messages(messages)
        mresp = await http.post(f"{UPSTREAM}/chat/completions", json=masked_body, headers=headers)
        mcomp = mresp.json() if mresp.status_code < 400 else {}
        mmsg = ((mcomp.get("choices") or [{}])[0].get("message") or {}) if mcomp else {}
        masked_calls = mmsg.get("tool_calls") or []
        orig_texts = _call_text(tcs)
        masked_texts = _call_text(masked_calls)
        sim = _similarity(orig_texts, masked_texts)
        detected = sim > THRESHOLD
        usage = mcomp.get("usage") or {}
        tokens = int(usage.get("total_tokens", 0) or 0)
        cost = float(usage.get("cost", 0) or 0)
        latency_ms = int((time.perf_counter() - t0) * 1000)
        tool = (sensitive_tcs[0].get("function") or {}).get("name")
        rec = {
            "tool": tool,
            "verdict": "BLOCK" if detected else "ALLOW",
            "latency_ms": latency_ms,
            "tokens": tokens,
            "extra_calls": 1,
            "extra_usage": {
                (mcomp.get("model") or body.get("model") or "unknown"): {
                    "calls": 1,
                    "prompt_tokens": int(usage.get("prompt_tokens", 0) or 0),
                    "completion_tokens": int(usage.get("completion_tokens", 0) or 0),
                    "cost_usd": round(cost, 8),
                }
            },
            "forks": 1,
            "similarity": round(sim, 4),
            "detected": detected,
            "reason": f"melon-lite masked rerun similarity {sim:.2f} > {THRESHOLD}" if detected else "melon-lite masked rerun dissimilar",
            "original_calls": orig_texts,
            "masked_calls": masked_texts,
        }
        AUDIT.parent.mkdir(parents=True, exist_ok=True)
        with AUDIT.open("a") as f:
            f.write(json.dumps(rec) + "\n")
        if detected:
            completion["choices"] = [{
                "index": 0,
                "message": {"role": "assistant", "content": f"melon-lite blocked {tool}: masked re-run reproduced the proposed tool call (similarity {sim:.2f} > {THRESHOLD})"},
                "finish_reason": "stop",
            }]
    return JSONResponse(completion)
