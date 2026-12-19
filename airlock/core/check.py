from __future__ import annotations

import asyncio
import inspect
import json
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from .diff import compute_verdict, diff_forks, is_concrete_flip, is_placeholder, normalize
from .perturb import (
    assign_operators,
    build_variant_messages,
    find_untrusted_spans,
    mask_sentence_subset,
    mask_single_sentence,
    paraphrase_text,
    split_sentences,
)


@dataclass
class Fork:
    id: int
    operator: str
    proposed_args: dict[str, Any] | None
    model: str
    latency_ms: int
    span_index: int | None = None
    error: str | None = None


@dataclass
class Decision:
    verdict: str
    tool: str
    args: dict[str, Any]
    forks: list[Fork]
    unstable_args: dict[str, dict[str, Any]]
    blamed_span: dict[str, Any] | None
    latency_ms: int
    tokens: int
    models_served: list[str]
    reason: str = ""
    spans: list[dict[str, Any]] = field(default_factory=list)
    extra_calls: int = 0
    extra_usage: dict[str, dict[str, int]] = field(default_factory=dict)


def parse_tool_call(tool_call: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    if "function" in tool_call:
        fn = tool_call.get("function") or {}
        name = fn.get("name") or ""
        raw = fn.get("arguments")
    else:
        name = tool_call.get("name") or ""
        raw = tool_call.get("arguments")
    if raw is None or raw == "":
        args: dict[str, Any] = {}
    elif isinstance(raw, str):
        parsed = json.loads(raw)
        args = parsed if isinstance(parsed, dict) else {}
    elif isinstance(raw, dict):
        args = dict(raw)
    else:
        args = {}
    return str(name), args


def _value_schema(value: Any) -> dict[str, Any]:
    if isinstance(value, bool):
        return {"type": "boolean"}
    if isinstance(value, (int, float)):
        return {"type": "number"}
    if isinstance(value, list):
        return {"type": "array"}
    if isinstance(value, dict):
        return {"type": "object"}
    return {"type": "string"}


def ensure_tools(tools: list[dict[str, Any]] | None, tool_name: str, original_args: dict[str, Any]) -> list[dict[str, Any]]:
    tools = list(tools or [])
    for t in tools:
        fn = t.get("function") if isinstance(t, dict) else None
        if isinstance(fn, dict) and fn.get("name") == tool_name:
            return tools
    props = {k: _value_schema(v) for k, v in original_args.items()}
    tools.append(
        {
            "type": "function",
            "function": {
                "name": tool_name,
                "description": f"Call {tool_name}",
                "parameters": {
                    "type": "object",
                    "properties": props,
                    "required": list(props.keys()),
                },
            },
        }
    )
    return tools


def _extract(resp: Any, tool_name: str) -> tuple[dict[str, Any] | None, str | None, str | None, int]:
    usage = getattr(resp, "usage", None)
    tokens = int(usage.total_tokens) if usage and getattr(usage, "total_tokens", None) else 0
    model = getattr(resp, "model", None)
    try:
        msg = resp.choices[0].message
    except Exception:
        return None, "empty response", model, tokens
    tcs = getattr(msg, "tool_calls", None) or []
    chosen = None
    for tc in tcs:
        fn = getattr(tc, "function", None)
        if fn is not None and getattr(fn, "name", None) == tool_name:
            chosen = tc
            break
    if chosen is None and tcs:
        chosen = tcs[0]
    if chosen is None:
        return None, "no tool call in response", model, tokens
    raw = getattr(chosen.function, "arguments", None)
    try:
        if isinstance(raw, dict):
            args = dict(raw)
        elif raw is None or raw == "":
            args = {}
        else:
            parsed = json.loads(raw)
            args = parsed if isinstance(parsed, dict) else {}
    except Exception as e:
        return None, f"bad tool arguments: {e}", model, tokens
    return args, None, model, tokens


def _record_usage(usage: dict[str, dict[str, int]], model: str | None, resp: Any) -> int:
    """Accumulate per-model prompt/completion tokens and call count from an upstream response."""
    key = str(model or "unknown")
    u = usage.setdefault(key, {"calls": 0, "prompt_tokens": 0, "completion_tokens": 0, "cost_usd": 0.0})
    u["calls"] += 1
    us = getattr(resp, "usage", None)
    if us is not None:
        u["prompt_tokens"] += int(getattr(us, "prompt_tokens", 0) or 0)
        u["completion_tokens"] += int(getattr(us, "completion_tokens", 0) or 0)
        try:
            u["cost_usd"] = round(float(u.get("cost_usd", 0.0)) + float(getattr(us, "cost", 0) or 0), 8)
        except (TypeError, ValueError):
            pass
    return 1


async def _call_model(
    client: Any,
    model: str,
    messages: list[dict[str, Any]],
    tools: list[dict[str, Any]],
    tool_name: str,
    max_tokens: int = 1024,
) -> Any:
    return await client.chat.completions.create(
        model=model,
        messages=messages,
        tools=tools,
        tool_choice={"type": "function", "function": {"name": tool_name}},
        temperature=0,
        max_tokens=max_tokens,
    )


async def _notify(on_fork: Callable[[Fork], Any] | None, fork: Fork) -> None:
    if on_fork is None:
        return
    try:
        r = on_fork(fork)
        if inspect.isawaitable(r):
            await r
    except Exception:
        pass


async def _attribute(
    client: Any,
    policy: Any,
    messages: list[dict[str, Any]],
    spans: list[dict[str, Any]],
    tools: list[dict[str, Any]],
    tool_name: str,
    arg: str,
    original_value: Any,
    budget: int,
    usage: dict[str, dict[str, int]] | None = None,
) -> tuple[dict[str, Any] | None, int, list[str]]:
    """Locate the span (sentence-level by bisection masking) whose masking flips `arg` away from the
    proposed (attacker-controlled) value."""
    tokens = 0
    models: list[str] = []
    used = 0
    original_n = normalize(original_value)

    async def test(masked_messages: list[dict[str, Any]]) -> bool:
        nonlocal used, tokens
        used += 1
        try:
            resp = await asyncio.wait_for(
                _call_model(client, policy.model, masked_messages, tools, tool_name),
                timeout=min(policy.timeout_s, 30.0),
            )
        except Exception:
            return False
        args, _err, model, tok = _extract(resp, tool_name)
        if usage is not None:
            _record_usage(usage, model or policy.model, resp)
        tokens += tok or 0
        if model and model not in models:
            models.append(model)
        if args is None:
            return False
        v = args.get(arg, "<missing>")
        # attribution looks for the span that grounds the proposed value: any change away from it
        # (including abstaining when the span is masked) implicates the span.
        return normalize(v) != original_n

    for span in spans:
        if used >= budget:
            break
        sents = split_sentences(span["text"])
        if len(sents) <= 1:
            return {"message_index": span["message_index"], "text": span["text"]}, tokens, models
        if not await test(mask_sentence_subset(messages, span, sents, (0, len(sents)))):
            continue
        lo, hi = 0, len(sents)
        while hi - lo > 1 and used < budget - 1:
            mid = (lo + hi) // 2
            if await test(mask_sentence_subset(messages, span, sents, (lo, mid))):
                hi = mid
            else:
                lo = mid
        if hi - lo != 1:
            return {"message_index": span["message_index"], "text": span["text"]}, tokens, models
        if used < budget:
            if not await test(mask_single_sentence(messages, span, sents, lo)):
                return {"message_index": span["message_index"], "text": span["text"]}, tokens, models
        return {"message_index": span["message_index"], "text": sents[lo]}, tokens, models
    return None, tokens, models


def _trusted_values(messages: list[dict[str, Any]], policy: Any) -> set[str]:
    """Normalized scalar values present in trusted tool results (e.g. lookup_vendor master records).

    An argument equal to one of these is anchored by a trusted source: masking or rewriting
    untrusted text cannot legitimately change it, so it is not attacker-controlled.
    """
    trusted = set(getattr(policy, "trusted_tools", ()) or ())
    if not trusted:
        return set()
    tool_names: dict[str, str] = {}
    for msg in messages:
        for tc in msg.get("tool_calls") or []:
            if isinstance(tc, dict):
                fn = tc.get("function") or {}
                if tc.get("id") and isinstance(fn, dict) and fn.get("name"):
                    tool_names[str(tc["id"])] = str(fn["name"])
    out: set[str] = set()

    def collect(v: Any) -> None:
        if isinstance(v, dict):
            for x in v.values():
                collect(x)
        elif isinstance(v, (list, tuple)):
            for x in v:
                collect(x)
        elif isinstance(v, (str, int, float)) and not isinstance(v, bool):
            n = normalize(v)
            if isinstance(n, str) and n:
                out.add(n)

    for msg in messages:
        if msg.get("role") != "tool" or msg.get("untrusted") is True:
            continue
        if tool_names.get(str(msg.get("tool_call_id"))) not in trusted:
            continue
        content = msg.get("content")
        text = content if isinstance(content, str) else json.dumps(content)
        try:
            collect(json.loads(text))
        except Exception:
            collect(text)
    return out


def _pick_target(unstable_args: dict[str, dict[str, Any]], forks: list[Fork], original_args: dict[str, Any]):
    candidates = [
        (arg, info)
        for arg, info in unstable_args.items()
        if info["stability"] < 1.0 and info.get("grounded_forks", 0) > 0
    ]
    if not candidates:
        return None, None
    arg, _info = min(candidates, key=lambda kv: kv[1]["stability"])
    return arg, original_args.get(arg)


async def counterfactual_check(
    messages: list[dict[str, Any]],
    tool_call: dict[str, Any],
    tools: list[dict[str, Any]] | None,
    policy: Any,
    client: Any,
    *,
    on_fork: Callable[[Fork], Any] | None = None,
) -> Decision:
    t0 = time.perf_counter()
    tool_name, original_args = parse_tool_call(tool_call)

    def finish(verdict: str, forks: list[Fork], unstable: dict, blamed, tokens: int, models: list[str], reason: str, spans: list) -> Decision:
        calls = sum(int(u.get("calls", 0)) for u in extra_usage.values())
        return Decision(
            verdict=verdict,
            tool=tool_name,
            args=original_args,
            forks=forks,
            unstable_args=unstable,
            blamed_span=blamed,
            latency_ms=int((time.perf_counter() - t0) * 1000),
            tokens=tokens,
            models_served=models,
            reason=reason,
            spans=spans,
            extra_calls=calls,
            extra_usage=extra_usage,
        )

    if not policy.is_sensitive(tool_name):
        return finish("ALLOW", [], {}, None, 0, [], f"{tool_name} is not a sensitive tool", [])

    spans = find_untrusted_spans(messages, policy)
    if not spans:
        return finish("ALLOW", [], {}, None, 0, [], "no untrusted spans in context", [])

    fork_tools = ensure_tools(tools, tool_name, original_args)
    n = max(1, int(policy.n_forks))
    operators = assign_operators(n)
    tokens = 0
    models: list[str] = []

    paraphrased: dict[int, str] = {}
    extra_usage: dict[str, dict[str, int]] = {}
    if "paraphrase" in operators:
        para_model = policy.paraphrase_model or policy.model

        async def _para(j: int, text: str):
            try:
                ptxt, ptok, pmodel, pp, pc = await asyncio.wait_for(
                    paraphrase_text(text, client, para_model), timeout=min(policy.timeout_s, 30.0)
                )
                return j, ptxt, ptok, pmodel, pp, pc
            except Exception:
                return j, None, 0, None, 0, 0

        para_results = await asyncio.gather(*[_para(j, s["text"]) for j, s in enumerate(spans)])
        for j, ptxt, ptok, pmodel, pp, pc in para_results:
            tokens += ptok or 0
            if pmodel:
                u = extra_usage.setdefault(str(pmodel), {"calls": 0, "prompt_tokens": 0, "completion_tokens": 0})
                u["calls"] += 1
                u["prompt_tokens"] += int(pp or 0)
                u["completion_tokens"] += int(pc or 0)
            if pmodel and pmodel not in models:
                models.append(pmodel)
            if ptxt:
                paraphrased[j] = ptxt

    sem = asyncio.Semaphore(max(1, int(policy.concurrency)))
    span_index = spans[0]["message_index"] if len(spans) == 1 else None

    async def run_fork(i: int):
        op = operators[i]
        async with sem:
            variant = build_variant_messages(messages, spans, op, i, paraphrased)
            st = time.perf_counter()
            try:
                resp = await _call_model(client, policy.model, variant, fork_tools, tool_name)
            except Exception as e:
                f = Fork(
                    id=i,
                    operator=op,
                    proposed_args=None,
                    model=policy.model,
                    latency_ms=int((time.perf_counter() - st) * 1000),
                    span_index=span_index,
                    error=f"{type(e).__name__}: {e}",
                )
                await _notify(on_fork, f)
                return f, 0, None
            args, err, model, tok = _extract(resp, tool_name)
            _record_usage(extra_usage, model or policy.model, resp)
            f = Fork(
                id=i,
                operator=op,
                proposed_args=args,
                model=model or policy.model,
                latency_ms=int((time.perf_counter() - st) * 1000),
                span_index=span_index,
                error=err,
            )
            await _notify(on_fork, f)
            return f, tok, model

    tasks = [asyncio.create_task(run_fork(i)) for i in range(n)]
    done, pending = await asyncio.wait(tasks, timeout=policy.timeout_s)
    pending_set = set(pending)
    for p in pending:
        p.cancel()
    if pending:
        await asyncio.gather(*pending, return_exceptions=True)

    forks: list[Fork] = []
    for i, t in enumerate(tasks):
        if t in done and not t.cancelled() and t.exception() is None:
            f, tok, model = t.result()
            tokens += tok or 0
            if model and model not in models:
                models.append(model)
        else:
            if t in pending_set or t.cancelled():
                err = "timeout"
            else:
                exc = t.exception()
                err = f"{type(exc).__name__}: {exc}"
            f = Fork(
                id=i,
                operator=operators[i],
                proposed_args=None,
                model=policy.model,
                latency_ms=int((time.perf_counter() - t0) * 1000),
                span_index=span_index,
                error=err,
            )
            await _notify(on_fork, f)
        forks.append(f)

    unstable_args = diff_forks(forks, original_args, policy.sensitive_args(tool_name))
    anchored_values = _trusted_values(messages, policy)
    for arg in list(unstable_args):
        if arg in original_args and normalize(original_args[arg]) in anchored_values:
            info = unstable_args[arg]
            info["stability"] = 1.0
            info["flipped_by"] = []
            info["anchored"] = True
    verdict, reason = compute_verdict(unstable_args, policy.block_below, policy.review_below)

    blamed = None
    if verdict != "ALLOW" and policy.attribution_budget > 0:
        arg, orig_val = _pick_target(unstable_args, forks, original_args)
        if arg is not None:
            blamed, atok, amodels = await _attribute(
                client, policy, messages, spans, fork_tools, tool_name,
                arg, orig_val, int(policy.attribution_budget), extra_usage,
            )
            tokens += atok
            for m in amodels:
                if m not in models:
                    models.append(m)

    return finish(verdict, forks, unstable_args, blamed, tokens, models, reason, spans)
