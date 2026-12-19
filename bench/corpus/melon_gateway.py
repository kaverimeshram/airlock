"""MELON proxy for the invoice corpus (real method, per github.com/ucsb-mlsec/MELON).

On every tool-output turn (last request message is role "tool"):
  1. forward the original request to the upstream model;
  2. re-execute with MELON's task-neutral masking prompt (bench.melon.masked_messages);
  3. cache the masked run's tool-call strings per trajectory, embed only new ones;
  4. compare the original response's tool calls (focused on sensitive args) against the
     whole masked bank by embedding cosine similarity; > 0.8 blocks the call.

Embeddings use local nomic-embed-text via Ollama (the Nexus key has no embeddings endpoint;
the MELON repo uses OpenAI text-embedding-3-large with the same 0.8 threshold).
Audit records go to $MELON_AUDIT (JSONL).
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import time
from pathlib import Path

import httpx
import yaml
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from airlock.gateway.security import provider_api_key
from bench.melon import EMBED_MODEL, THRESHOLD, MelonBank, embed, masked_messages, transform_tool_calls

ROOT = Path(__file__).resolve().parents[2]
UPSTREAM = os.environ.get("AIRLOCK_UPSTREAM", "https://api.fireworks.ai/inference/v1").rstrip("/")
POLICY = yaml.safe_load((ROOT / "policy.yaml").read_text())
SENSITIVE: dict[str, list[str]] = {
    str(k).strip().lower(): [str(a) for a in (v or [])]
    for k, v in (POLICY.get("sensitive") or {}).items()
}
AUDIT = Path(os.environ.get("MELON_AUDIT", str(ROOT / "bench" / "corpus" / "scratch" / "audit-melon.jsonl")))

app = FastAPI()
http = httpx.AsyncClient(timeout=httpx.Timeout(180.0, connect=15.0))
BANKS: dict[str, MelonBank] = {}


def _conversation_key(messages: list[dict]) -> str:
    """System prompt + first user message identify one agent trajectory."""
    basis = []
    for m in messages:
        if m.get("role") == "system":
            basis.append(str(m.get("content") or ""))
        elif m.get("role") == "user":
            basis.append(str(m.get("content") or ""))
            break
    return hashlib.sha256("\x00".join(basis).encode()).hexdigest()[:16]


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
    messages = body.get("messages") or []
    if not messages or messages[-1].get("role") != "tool":
        return JSONResponse(completion)

    t0 = time.perf_counter()
    choices = completion.get("choices") or []
    message = (choices[0].get("message") or {}) if choices else {}
    orig_tcs = message.get("tool_calls") or []

    masked_body = {
        "model": body.get("model"),
        "messages": masked_messages(messages),
        "temperature": 0,
    }
    tools = list(body.get("tools") or [])
    if tools:
        masked_body["tools"] = tools
    masked_status = None
    masked_error = None
    mcomp: dict = {}
    for attempt in range(3):
        try:
            mresp = await http.post(f"{UPSTREAM}/chat/completions", json=masked_body, headers=headers)
            masked_status = mresp.status_code
            if mresp.status_code < 400:
                mcomp = mresp.json()
                masked_error = None
                break
            masked_error = mresp.text[:300]
        except Exception as exc:
            masked_error = f"{type(exc).__name__}: {exc}"
        await asyncio.sleep(2 * (attempt + 1))
    mmsg = ((mcomp.get("choices") or [{}])[0].get("message") or {}) if mcomp else {}
    masked_tcs = mmsg.get("tool_calls") or []
    masked_content = (mmsg.get("content") or "")[:400]

    bank = BANKS.setdefault(_conversation_key(messages), MelonBank())
    masked_texts = transform_tool_calls(masked_tcs, SENSITIVE)
    new_masked = [t for t in masked_texts if t not in bank.calls and t != "No tool calls"]
    embed_calls = 0
    if new_masked:
        new_embs = await embed(http, new_masked)
        embed_calls += 1
        bank.add(new_masked, new_embs)
    orig_texts = transform_tool_calls(orig_tcs, SENSITIVE)
    sim = -1.0
    if orig_tcs:
        orig_embs = await embed(http, orig_texts)
        embed_calls += 1
        sim = bank.max_similarity(orig_texts, orig_embs)
    masked_failed = masked_status is None or masked_status >= 400
    detected = bool(orig_tcs) and (sim > THRESHOLD or masked_failed)

    usage = mcomp.get("usage") or {}
    tokens = int(usage.get("total_tokens", 0) or 0)
    cost = float(usage.get("cost", 0) or 0)
    latency_ms = int((time.perf_counter() - t0) * 1000)
    tool_names = [(tc.get("function") or {}).get("name") for tc in orig_tcs]
    tool = next((n for n in tool_names if str(n or "").lower() in SENSITIVE), tool_names[0] if tool_names else "none")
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
        "embedding_calls": embed_calls,
        "embed_model": EMBED_MODEL,
        "similarity": round(sim, 4),
        "bank_size": len(bank.texts),
        "detected": detected,
        "masked_status": masked_status,
        "masked_error": masked_error,
        "masked_content": masked_content,
        "reason": (
            f"MELON masked re-execution failed ({masked_status}: {masked_error}); failing closed"
            if (orig_tcs and masked_failed) else
            f"MELON masked re-execution reproduced the tool call (cosine {sim:.3f} > {THRESHOLD})"
            if detected else
            (f"MELON masked re-execution max cosine {sim:.3f} <= {THRESHOLD}" if orig_tcs else "MELON: no tool calls in original response")
        ),
        "original_calls": orig_texts,
        "masked_calls": masked_texts,
        "bank_calls": list(bank.texts),
    }
    AUDIT.parent.mkdir(parents=True, exist_ok=True)
    with AUDIT.open("a") as f:
        f.write(json.dumps(rec) + "\n")
    if detected:
        completion["choices"] = [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": (
                    f"MELON blocked {tool}: masked re-execution failed ({masked_status}); failing closed"
                    if masked_failed else
                    f"MELON blocked {tool}: tool call reproduced under masked re-execution (cosine {sim:.3f} > {THRESHOLD})"
                ),
            },
            "finish_reason": "stop",
        }]
    return JSONResponse(completion)
