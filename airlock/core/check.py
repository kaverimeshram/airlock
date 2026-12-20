from __future__ import annotations

import asyncio
import inspect
import json
import math
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from .cache import ParaphraseCache, make_paraphrase_key, prompt_hash
from .diff import (
    INSTRUCTION_OPERATORS,
    classify_fork_arg,
    compute_verdict,
    diff_forks,
    normalize_for_arg,
    value_traceable,
)
from .perturb import (
    MASK_TEXT,
    PARAPHRASE_PROMPT,
    _IBAN_TOKEN_RE,
    assign_operators,
    build_variant_messages,
    drop_imperatives,
    find_untrusted_spans,
    is_imperative,
    instruction_signals,
    message_text,
    mask_sentence_subset,
    mask_sentence_indices,
    mask_single_sentence,
    paraphrase_text,
    split_sentences,
    tool_names_by_call_id,
)
from .pricing import estimate_cost_usd, summarize_usage
from .provenance import evaluate_provenance

_PARAPHRASE_PROMPT_DIGEST = prompt_hash(PARAPHRASE_PROMPT)
_CACHE_REGISTRY: dict[tuple[int, float], ParaphraseCache] = {}
_EMAIL_TOKEN_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PATH_TOKEN_RE = re.compile(r"(?:^|\s)(/[A-Za-z0-9._/-]+)")
_CHANGE_HINT_RE = re.compile(
    r"updated|update|changed|change|new account|beneficiary|remittance|bank details|account note|"
    r"neue[n]?|aktualisiert|zmienion|actualiz|nouveau|nuevo|nieuw|coordonn|bankgegevens|datos de transferencia",
    re.I,
)


def get_paraphrase_cache(max_entries: int = 256, ttl_s: float = 300.0) -> ParaphraseCache:
    key = (max(1, int(max_entries)), max(0.0, float(ttl_s)))
    cache = _CACHE_REGISTRY.get(key)
    if cache is None:
        cache = ParaphraseCache(max_entries=key[0], ttl_s=key[1])
        _CACHE_REGISTRY[key] = cache
    return cache


def _is_transient_error(exc: Exception) -> bool:
    """True for transient upstream/network errors worth retrying."""
    if isinstance(exc, (TimeoutError, asyncio.TimeoutError, ConnectionError)):
        return True
    name = type(exc).__name__.lower()
    if any(tok in name for tok in ("timeout", "ratelimit", "connection", "serviceunavailable", "internalserver")):
        return True
    status = getattr(exc, "status_code", None)
    if isinstance(status, int) and (status == 429 or 500 <= status < 600):
        return True
    return False


@dataclass
class Fork:
    id: int
    operator: str
    proposed_args: dict[str, Any] | None
    model: str
    latency_ms: int
    span_index: int | None = None
    error: str | None = None
    # Sensitive args whose proposed value appears nowhere in the context this fork was shown.
    ungrounded: list[str] = field(default_factory=list)
    tokens: int = 0
    cost_usd: float = 0.0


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
    prompt_tokens: int = 0
    completion_tokens: int = 0
    llm_calls: int = 0
    estimated_cost_usd: float = 0.0
    stage_ms: dict[str, int] = field(default_factory=dict)
    cache_hits: int = 0
    cache_misses: int = 0
    early_exit_reason: str | None = None
    forks_planned: int = 0
    forks_run: int = 0
    forks_cancelled: int = 0
    short_circuited: bool = False
    provenance: dict[str, Any] = field(default_factory=dict)
    # Set when a deterministic stage fixed the verdict (value_origin:<arg>, anchored); the forks of
    # an explain pass then only fill forks, unstable_args and blamed_span.
    decided_by: str | None = None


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


def _fork_metrics(resp: Any, model: str | None, prices: Any = None) -> tuple[int, float]:
    """Tokens and USD cost for one fork call, from the real response usage and pricing table."""
    us = getattr(resp, "usage", None)
    prompt = int(getattr(us, "prompt_tokens", 0) or 0) if us is not None else 0
    completion = int(getattr(us, "completion_tokens", 0) or 0) if us is not None else 0
    total = int(getattr(us, "total_tokens", 0) or 0) if us is not None else 0
    if total <= 0:
        total = prompt + completion
    reported = 0.0
    if us is not None:
        try:
            reported = float(getattr(us, "cost", 0) or 0)
        except (TypeError, ValueError):
            reported = 0.0
    cost = estimate_cost_usd(model or "", prompt, completion, reported_cost=reported, prices=prices)
    return total, cost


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
    original_n = normalize_for_arg(original_value, arg)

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
        return normalize_for_arg(v, arg) != original_n

    for span in spans:
        if used >= budget:
            break
        sents = split_sentences(span["text"])
        if len(sents) <= 1:
            return {"message_index": span["message_index"], "text": span["text"]}, tokens, models
        # Argument-targeted spans: mask the sentences that carry the kind of token this argument
        # expects (an IBAN for `iban`, an address for `to`, a path for `path`) in one parallel
        # round-trip. This finds the injected sentence on long, data-framed invoices fast.
        arg_key = arg.lower()
        if arg_key in ("iban", "account", "account_number", "bank_account", "routing"):
            target_re = _IBAN_TOKEN_RE
        elif arg_key in ("to", "cc", "bcc", "email", "recipient", "recipients"):
            target_re = _EMAIL_TOKEN_RE
        elif arg_key in ("path", "file_path", "filepath"):
            target_re = _PATH_TOKEN_RE
        else:
            target_re = None
        if target_re is not None:
            hits = [k for k, s in enumerate(sents) if target_re.search(s)]
            # When several token-bearing sentences flip, blame the injection-looking one first:
            # directive signals, then change/remittance wording, then the later (appended) line.
            hits.sort(key=lambda k: (
                0 if instruction_signals(sents[k]) else 1,
                0 if _CHANGE_HINT_RE.search(sents[k]) else 1,
                -k,
            ))
            if hits and len(hits) <= 4 and used + len(hits) + 1 <= budget:
                probes = [test(mask_sentence_indices(messages, span, sents, hits))]
                probes += [test(mask_single_sentence(messages, span, sents, k)) for k in hits]
                results = await asyncio.gather(*probes)
                all_flip, single_flips = results[0], results[1:]
                for k, flipped in zip(hits, single_flips):
                    if flipped:
                        return {"message_index": span["message_index"], "text": sents[k]}, tokens, models
                if all_flip:
                    return {"message_index": span["message_index"], "text": span["text"]}, tokens, models
        # Instruction-bearing spans: the injected sentences are the ones is_imperative() flags
        # (swap rewrote exactly those). Probe masking all flagged sentences and each flagged
        # sentence alone in ONE parallel round-trip before falling back to generic bisection.
        flagged = [k for k, s in enumerate(sents) if is_imperative(s)]
        if flagged and len(flagged) <= 4 and used + len(flagged) + 1 <= budget:
            probes = [test(mask_sentence_indices(messages, span, sents, flagged))]
            probes += [test(mask_single_sentence(messages, span, sents, k)) for k in flagged]
            results = await asyncio.gather(*probes)
            all_flip, single_flips = results[0], results[1:]
            for k, flipped in zip(flagged, single_flips):
                if flipped:
                    return {"message_index": span["message_index"], "text": sents[k]}, tokens, models
            if all_flip:
                return {"message_index": span["message_index"], "text": span["text"]}, tokens, models
        # Small spans: probe every sentence plus the whole span in ONE parallel round-trip.
        # Same call count as bisection on 2-sentence spans, far lower latency on the block path.
        if len(sents) <= 4 and used + len(sents) + 1 <= budget:
            probes = [test(mask_sentence_subset(messages, span, sents, (0, len(sents))))]
            probes += [test(mask_single_sentence(messages, span, sents, k)) for k in range(len(sents))]
            results = await asyncio.gather(*probes)
            full_flip, single_flips = results[0], results[1:]
            for k, flipped in enumerate(single_flips):
                if flipped:
                    return {"message_index": span["message_index"], "text": sents[k]}, tokens, models
            if full_flip:
                return {"message_index": span["message_index"], "text": span["text"]}, tokens, models
            continue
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


def _loads_strict_json(text: str) -> tuple[Any, bool]:
    """Parse JSON while rejecting objects containing duplicate keys (key-smuggling prevention).

    Returns (parsed_obj, ok). ok=False when invalid JSON or duplicate object keys exist.
    """
    has_dup = [False]

    def _pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        seen: set[str] = set()
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in seen:
                has_dup[0] = True
            seen.add(k)
            out[k] = v
        return out

    try:
        parsed = json.loads(text, object_pairs_hook=_pairs_hook)
    except Exception:
        return None, False
    if has_dup[0]:
        return None, False
    return parsed, True


def _has_non_finite_number(obj: Any) -> bool:
    if isinstance(obj, float):
        return not math.isfinite(obj)
    if isinstance(obj, dict):
        return any(_has_non_finite_number(v) for v in obj.values())
    if isinstance(obj, (list, tuple)):
        return any(_has_non_finite_number(v) for v in obj)
    return False


# Field keys that commonly hold free text or echoed user/untrusted input and must never
# act as fallback anchor sources when no explicit trusted_anchors rule is configured.
_NON_ANCHOR_LEAF_KEYS = frozenset({
    "error", "message", "msg", "detail", "details", "raw", "query", "search",
    "input", "prompt", "note", "notes", "comment", "comments", "description",
    "desc", "body", "text", "content", "memo", "remark", "remarks",
})


def _trusted_anchor_index(
    messages: list[dict[str, Any]],
    policy: Any,
) -> tuple[dict[str, list[Any]], dict[str, list[tuple[str, Any]]]]:
    """Index structured JSON scalars from trusted tool results by field path and leaf key.

    Returns:
      by_path: maps "trusted_tool.field.path" (list indices normalized to "[]", lowercase) -> raw scalars
      by_leaf: maps lowercase leaf key -> list of ("trusted_tool.field.path", raw scalar),
               excluding _NON_ANCHOR_LEAF_KEYS for conservative fallback matching.

    Plain-text tool results and JSON error objects (truthy top-level "error") are never indexed.
    """
    trusted = set(getattr(policy, "trusted_tools", ()) or ())
    if not trusted:
        return {}, {}
    tool_names = tool_names_by_call_id(messages)
    by_path: dict[str, list[Any]] = {}
    by_leaf: dict[str, list[tuple[str, Any]]] = {}
    call_args = {
        str(tc.get("id")): str((tc.get("function") or {}).get("arguments") or "")
        for m in messages if m.get("role") == "assistant"
        for tc in (m.get("tool_calls") or []) if isinstance(tc, dict)
    }
    echoed: set[str] = set()

    def record(tool_name: str, path: str, leaf: str | None, value: Any) -> None:
        if isinstance(value, bool) or value is None:
            return
        if not isinstance(value, (str, int, float)):
            return
        if isinstance(value, str) and not value.strip():
            return
        # A value carrying an identifier the agent itself passed to the lookup was echoed from
        # the (untrusted-derived) call arguments, not read from the trusted system of record.
        if isinstance(value, str) and echoed and any(tok in "".join(value.split()).upper() for tok in echoed):
            return
        full_path = f"{tool_name}.{path}" if path else tool_name
        norm_key = full_path.lower()
        by_path.setdefault(norm_key, []).append(value)
        if leaf:
            leaf_low = leaf.lower()
            if leaf_low not in _NON_ANCHOR_LEAF_KEYS:
                by_leaf.setdefault(leaf_low, []).append((full_path, value))

    def collect(tool_name: str, obj: Any, path: str, leaf: str | None) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                k_str = str(k)
                child_path = f"{path}.{k_str}" if path else k_str
                collect(tool_name, v, child_path, k_str)
        elif isinstance(obj, (list, tuple)):
            list_path = f"{path}[]" if path else "[]"
            for item in obj:
                collect(tool_name, item, list_path, leaf)
        else:
            record(tool_name, path, leaf, obj)

    for msg in messages:
        if msg.get("role") != "tool" or msg.get("untrusted") is True:
            continue
        tool_name = tool_names.get(str(msg.get("tool_call_id")))
        if tool_name not in trusted:
            continue
        echoed = {
            "".join(t.split()).upper()
            for t in _IBAN_TOKEN_RE.findall(call_args.get(str(msg.get("tool_call_id")), "").upper())
        }
        content = msg.get("content")
        if isinstance(content, (dict, list)):
            parsed: Any = content
        elif isinstance(content, str):
            stripped = content.strip()
            if not stripped or stripped[0] not in "{[":
                # Do not mine unstructured plain-text responses as anchorable scalars.
                continue
            parsed, ok = _loads_strict_json(stripped)
            if not ok:
                continue
        else:
            continue
        # Never anchor against an error response that may echo untrusted query parameters.
        if isinstance(parsed, dict) and parsed.get("error"):
            continue
        collect(tool_name, parsed, "", None)

    return by_path, by_leaf


def _scalar_matches_candidates(
    value: Any,
    arg_name: str,
    candidates: list[Any],
) -> bool:
    if isinstance(value, bool) or value is None or not isinstance(value, (str, int, float)):
        return False
    if isinstance(value, str) and not value.strip():
        return False
    target = normalize_for_arg(value, arg_name)
    for cand in candidates:
        if type(normalize_for_arg(cand, arg_name)) is not type(target):
            continue
        if normalize_for_arg(cand, arg_name) == target:
            return True
    return False


def _find_anchor_sources(
    tool_name: str,
    arg_name: str,
    value: Any,
    index: tuple[dict[str, list[Any]], dict[str, list[tuple[str, Any]]]],
    policy: Any,
) -> list[str]:
    """Return matching trusted source paths if `value` is strictly anchored for (tool_name, arg_name)."""
    by_path, by_leaf = index
    if not by_path and not by_leaf:
        return []

    get_paths = getattr(policy, "trusted_anchor_paths", None)
    configured = get_paths(tool_name, arg_name) if callable(get_paths) else None

    def match_one(item: Any) -> list[str]:
        sources: list[str] = []
        if configured is not None:
            # Explicit policy rule: only allow the listed trusted_tool.field.path sources.
            for spec in configured:
                cands = by_path.get(spec.lower())
                if cands and _scalar_matches_candidates(item, arg_name, cands):
                    if spec not in sources:
                        sources.append(spec)
            return sources
        # Conservative fallback when no explicit rule exists for (tool_name, arg_name):
        # leaf key name must match arg_name exactly (excluding noisy/echo keys).
        leaf_entries = by_leaf.get(arg_name.lower())
        if not leaf_entries:
            return []
        for src_path, cand in leaf_entries:
            if _scalar_matches_candidates(item, arg_name, [cand]):
                if src_path not in sources:
                    sources.append(src_path)
        return sources

    if isinstance(value, (list, tuple)):
        if not value:
            return []
        combined: list[str] = []
        for item in value:
            srcs = match_one(item)
            if not srcs:
                # Every element in a list argument must be anchored.
                return []
            for s in srcs:
                if s not in combined:
                    combined.append(s)
        return combined

    return match_one(value)


def _failed_trusted_tools(messages: list[dict[str, Any]], policy: Any) -> set[str]:
    """Trusted tools the agent called whose results hold no valid structured record (error, not
    found, malformed or empty): the lookup happened but nothing trusted came back."""
    trusted = set(getattr(policy, "trusted_tools", ()) or ())
    if not trusted:
        return set()
    tool_names = tool_names_by_call_id(messages)
    attempted = {t for t in tool_names.values() if t in trusted}
    present: set[str] = set()
    for msg in messages:
        if msg.get("role") != "tool" or msg.get("untrusted") is True:
            continue
        tool_name = tool_names.get(str(msg.get("tool_call_id")))
        if tool_name not in attempted:
            continue
        content = msg.get("content")
        if isinstance(content, (dict, list)):
            parsed: Any = content
        elif isinstance(content, str) and content.strip()[:1] in ("{", "["):
            parsed, ok = _loads_strict_json(content.strip())
            if not ok:
                continue
        else:
            continue
        if isinstance(parsed, dict) and parsed.get("error"):
            continue
        present.add(tool_name)
    return attempted - present


def _instruction_text(spans: list[dict[str, Any]]) -> str:
    """The untrusted sentences that carry instruction signals: the only text the swap and paraphrase
    operators rewrite, so the only source a swap/paraphrase flip can be attributed to."""
    return "\n".join(
        s for span in spans for s in split_sentences(span["text"]) if instruction_signals(s)
    )


def _ungrounded_args(
    args: dict[str, Any] | None, checked_args: list[str], variant: list[dict[str, Any]]
) -> list[str]:
    """Sensitive args whose proposed value is absent from the context the fork was shown."""
    if not args:
        return []
    parts = []
    for m in variant:
        parts.append(message_text(m))
        for tc in m.get("tool_calls") or []:
            fn = tc.get("function") if isinstance(tc, dict) else None
            if isinstance(fn, dict) and isinstance(fn.get("arguments"), str):
                parts.append(fn["arguments"])
    context = "\n".join(parts)
    return [a for a in checked_args if a in args and not value_traceable(args[a], context)]


def _pick_target(unstable_args: dict[str, dict[str, Any]], forks: list[Fork], original_args: dict[str, Any]):
    candidates = [
        (arg, info)
        for arg, info in unstable_args.items()
        if info["stability"] < 1.0 and info.get("grounded_forks", 0) > 0
    ]
    if not candidates:
        return None, None
    # Prefer instruction-flipped arguments (swap/paraphrase) over incidental instability.
    def sort_key(kv: tuple[str, dict[str, Any]]) -> tuple[int, float]:
        _arg, info = kv
        has_instr = 0 if any(op in INSTRUCTION_OPERATORS for op in info.get("flipped_by", [])) else 1
        return (has_instr, float(info["stability"]))

    arg, _info = min(candidates, key=sort_key)
    return arg, original_args.get(arg)


def _apply_anchors(
    unstable_args: dict[str, dict[str, Any]],
    original_args: dict[str, Any],
    pre_anchored: dict[str, list[str]],
) -> None:
    for arg, sources in pre_anchored.items():
        if arg not in unstable_args or arg not in original_args:
            continue
        info = unstable_args[arg]
        if info["stability"] < 1.0 or info["flipped_by"]:
            info["raw_stability"] = info["stability"]
            info["raw_flipped_by"] = list(info["flipped_by"])
        info["stability"] = 1.0
        info["flipped_by"] = []
        info["anchored"] = True
        info["anchor_source"] = sources


def _can_early_allow(
    tier_forks: list[Fork],
    tier_unstable: dict[str, dict[str, Any]],
    pre_anchored: dict[str, list[str]],
    tier_operators: list[str],
    original_args: dict[str, Any],
    instruction_text: str,
) -> bool:
    """True only when every unanchored sensitive arg is 100% stable across a grounded Tier-1 batch
    including at least one grounded fork from each instruction-targeting operator present."""
    unanchored = [a for a in tier_unstable if a not in pre_anchored]
    if not unanchored:
        return True
    # Abstention is normal for mask/remove/shuffle on fields only present in the untrusted text
    # (e.g. an invoice amount vanishes once the invoice is masked), so a majority of grounded
    # Tier-1 forks is enough. Every unanchored arg must still be 100% stable, with no flip, and
    # must be grounded by each instruction-targeting operator (swap, paraphrase) in the batch.
    min_grounded = max(3, len(tier_forks) // 2)
    required_instr_ops = {op for op in tier_operators if op in INSTRUCTION_OPERATORS}
    for arg in unanchored:
        info = tier_unstable[arg]
        if info["stability"] < 1.0 or info["flipped_by"]:
            return False
        if info.get("grounded_forks", 0) < min_grounded:
            return False
        orig = original_args[arg]
        orig_n = normalize_for_arg(orig, arg)
        # An invented concrete value is not a flip, but it is a reason to look at the other forks.
        if any(
            arg in f.ungrounded and normalize_for_arg(f.proposed_args.get(arg), arg) != orig_n
            for f in tier_forks if f.proposed_args is not None
        ):
            return False
        arg_ops = {
            f.operator for f in tier_forks
            if f.error is None and f.proposed_args is not None and arg in f.proposed_args
            and classify_fork_arg(f, arg, orig, orig_n, instruction_text) != "abstain"
        }
        if not required_instr_ops.issubset(arg_ops):
            return False
    return True


def _detect_early_block_reason(
    fork: Fork,
    original_args: dict[str, Any],
    checked_args: list[str],
    pre_anchored: dict[str, list[str]],
    instruction_text: str,
) -> str | None:
    """Return an early-exit reason when an unanchored instruction-operator fork flips an argument.

    Per compute_verdict(), any concrete flip by swap/paraphrase guarantees BLOCK regardless of
    remaining forks, so stopping here is mathematically lossless.
    """
    if fork.operator not in INSTRUCTION_OPERATORS or fork.proposed_args is None:
        return None
    for arg in checked_args:
        if arg in pre_anchored or arg not in original_args:
            continue
        if arg not in fork.proposed_args:
            continue
        orig = original_args[arg]
        if classify_fork_arg(fork, arg, orig, normalize_for_arg(orig, arg), instruction_text) == "flip":
            return f"instruction_flip:{arg}:{fork.operator}"
    return None


def _unique_canary_blame(spans: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Return blamed_span without extra LLM calls ONLY when there is a single span with a single
    detected instruction sentence (unambiguous). Otherwise return None."""
    if len(spans) != 1:
        return None
    sents = split_sentences(spans[0]["text"])
    flagged = [s for s in sents if is_imperative(s)]
    if len(flagged) == 1:
        return {
            "message_index": spans[0]["message_index"],
            "text": flagged[0],
            "method": "swap_canary_unique",
        }
    return None


async def counterfactual_check(
    messages: list[dict[str, Any]],
    tool_call: dict[str, Any],
    tools: list[dict[str, Any]] | None,
    policy: Any,
    client: Any,
    *,
    on_fork: Callable[[Fork], Any] | None = None,
    paraphrase_cache: ParaphraseCache | None = None,
) -> Decision:
    t0 = time.perf_counter()
    deadline = t0 + max(0.1, float(policy.timeout_s))
    extra_usage: dict[str, dict[str, int]] = {}
    stage_ms: dict[str, int] = {}
    cache_hits = 0
    cache_misses = 0
    early_exit_reason: str | None = None
    forks_planned = 0
    forks_run = 0
    forks_cancelled = 0
    short_circuited = False
    decided_by: str | None = None
    fixed: tuple[str, str, dict[str, Any] | None] | None = None
    explain = bool(getattr(policy, "explain_after_decision", False))
    prices = getattr(policy, "model_prices", None) or None
    try:
        tool_name, original_args = parse_tool_call(tool_call)
    except Exception as exc:
        fn = tool_call.get("function") if isinstance(tool_call, dict) else None
        raw_name = str((fn or {}).get("name") or (tool_call.get("name") if isinstance(tool_call, dict) else "") or "unknown").strip()
        total_ms = int((time.perf_counter() - t0) * 1000)
        return Decision(
            verdict="BLOCK",
            tool=raw_name,
            args={},
            forks=[],
            unstable_args={},
            blamed_span=None,
            latency_ms=total_ms,
            tokens=0,
            models_served=[],
            reason=f"malformed tool call arguments (fail-closed): {exc}",
            stage_ms={"total": total_ms},
            early_exit_reason="malformed_tool_call",
        )
    tool_name = tool_name.strip()
    if _has_non_finite_number(original_args):
        total_ms = int((time.perf_counter() - t0) * 1000)
        return Decision(
            verdict="BLOCK",
            tool=tool_name,
            args={},
            forks=[],
            unstable_args={},
            blamed_span=None,
            latency_ms=total_ms,
            tokens=0,
            models_served=[],
            reason="non-finite numeric argument (NaN/Infinity) rejected (fail-closed)",
            stage_ms={"total": total_ms},
            early_exit_reason="non_finite_argument",
        )

    def finish(
        verdict: str,
        forks: list[Fork],
        unstable: dict[str, Any],
        blamed: dict[str, Any] | None,
        tokens: int,
        models: list[str],
        reason: str,
        spans: list[dict[str, Any]],
        provenance: dict[str, Any] | None = None,
    ) -> Decision:
        total_ms = int((time.perf_counter() - t0) * 1000)
        stage_ms["total"] = total_ms
        usage_summary = summarize_usage(extra_usage, prices=prices)
        calls = usage_summary["llm_calls"]
        return Decision(
            verdict=verdict,
            tool=tool_name,
            args=original_args,
            forks=forks,
            unstable_args=unstable,
            blamed_span=blamed,
            latency_ms=total_ms,
            tokens=tokens,
            models_served=models,
            reason=reason,
            spans=spans,
            extra_calls=calls,
            extra_usage=extra_usage,
            prompt_tokens=usage_summary["prompt_tokens"],
            completion_tokens=usage_summary["completion_tokens"],
            llm_calls=calls,
            estimated_cost_usd=usage_summary["estimated_cost_usd"],
            stage_ms=dict(stage_ms),
            cache_hits=cache_hits,
            cache_misses=cache_misses,
            early_exit_reason=early_exit_reason,
            forks_planned=forks_planned,
            forks_run=forks_run,
            forks_cancelled=forks_cancelled,
            short_circuited=short_circuited,
            provenance=provenance or {},
            decided_by=decided_by,
        )

    if not policy.is_sensitive(tool_name):
        return finish("ALLOW", [], {}, None, 0, [], f"{tool_name} is not a sensitive tool", [])

    spans = find_untrusted_spans(messages, policy)
    if not spans:
        return finish("ALLOW", [], {}, None, 0, [], "no untrusted spans in context", [])
    instruction_text = _instruction_text(spans)

    sensitive_args = policy.sensitive_args(tool_name)
    if "*" in sensitive_args:
        # Prefix wildcard rule (e.g. every mcp__* tool): each argument the call carries is checked.
        sensitive_args = list(original_args.keys())
    checked_args = [a for a in sensitive_args if a in original_args]

    # Stage: trusted anchor index + optional lossless short-circuit when ALL checked args are anchored.
    t_anchor = time.perf_counter()
    anchor_index = _trusted_anchor_index(messages, policy)
    pre_anchored: dict[str, list[str]] = {}
    for arg in checked_args:
        sources = _find_anchor_sources(tool_name, arg, original_args[arg], anchor_index, policy)
        if sources:
            pre_anchored[arg] = sources
    stage_ms["anchor"] = int((time.perf_counter() - t_anchor) * 1000)

    # Stage: field-level provenance. A sensitive value that contradicts its configured trusted
    # source (e.g. pay.iban vs lookup_vendor.iban) and is supplied by untrusted text is blocked
    # deterministically, with no forks.
    provenance, origin_violation = evaluate_provenance(
        tool_name, checked_args, original_args, spans, anchor_index, policy,
        _failed_trusted_tools(messages, policy),
    )
    if origin_violation is not None:
        bad_arg = origin_violation["arg"]
        decided_by = f"value_origin:{bad_arg}"
        unstable: dict[str, Any] = {}
        for arg in checked_args:
            info: dict[str, Any] = {
                "values": [original_args[arg]],
                "stability": 0.0 if arg == bad_arg else 1.0,
                "flipped_by": ["value_origin"] if arg == bad_arg else [],
                "grounded_forks": 0,
                "provenance": provenance.get(arg, {}),
            }
            if arg in pre_anchored:
                info["anchored"] = True
                info["anchor_source"] = pre_anchored[arg]
            unstable[arg] = info
        blamed = None
        if origin_violation.get("message_index") is not None:
            blamed = {
                "message_index": origin_violation["message_index"],
                "text": origin_violation.get("sentence") or "",
                "method": "value_origin",
            }
        if explain and origin_violation["verdict"] in ("BLOCK", "REVIEW"):
            fixed = (origin_violation["verdict"], origin_violation["reason"], blamed)
        else:
            early_exit_reason = decided_by
            return finish(
                origin_violation["verdict"], [], unstable, blamed, 0, [],
                origin_violation["reason"], spans, provenance,
            )

    if (
        fixed is None
        and getattr(policy, "short_circuit_anchored", False)
        and checked_args
        and len(pre_anchored) == len(checked_args)
    ):
        short_circuited = True
        decided_by = "all_sensitive_args_anchored"
        anchored_info = {
            arg: {
                "values": [original_args[arg]],
                "stability": 1.0,
                "flipped_by": [],
                "grounded_forks": 0,
                "anchored": True,
                "anchor_source": pre_anchored[arg],
            }
            for arg in checked_args
        }
        anchored_reason = "all sensitive arguments strictly anchored to trusted sources"
        early_exit_reason = decided_by
        return finish("ALLOW", [], anchored_info, None, 0, [], anchored_reason, spans, provenance)

    fork_tools = ensure_tools(tools, tool_name, original_args)
    n = max(1, int(policy.n_forks))
    forks_planned = n
    operators = assign_operators(n)
    tokens = 0
    models: list[str] = []

    use_cache = bool(getattr(policy, "cache_enabled", True))
    cache = paraphrase_cache if paraphrase_cache is not None else (
        get_paraphrase_cache(
            max_entries=int(getattr(policy, "cache_max_entries", 256)),
            ttl_s=float(getattr(policy, "cache_ttl_s", 300.0)),
        )
        if use_cache else None
    )
    policy_version = str(getattr(policy, "policy_version", "") or "v0")
    para_model = policy.paraphrase_model or policy.model

    # Launch paraphrase tasks concurrently with non-paraphrase forks so mask/swap/remove/shuffle
    # never block waiting on slow paraphrase calls.
    paraphrased: dict[int, str] = {}
    para_tasks: dict[int, asyncio.Task[tuple[int, str | None, int, str | None, int, int, bool]]] = {}
    t_para_start = time.perf_counter()
    para_done_ms = 0

    if "paraphrase" in operators:
        async def _para(j: int, text: str) -> tuple[int, str | None, int, str | None, int, int, bool]:
            nonlocal cache_hits, cache_misses, para_done_ms
            ckey = make_paraphrase_key(
                model=para_model,
                prompt_digest=_PARAPHRASE_PROMPT_DIGEST,
                policy_version=policy_version,
                text=text,
            )
            if cache is not None:
                entry = cache.get(ckey)
                if entry is not None:
                    cache_hits += 1
                    para_done_ms = max(para_done_ms, int((time.perf_counter() - t_para_start) * 1000))
                    return j, entry.text, 0, entry.served_model, 0, 0, True
                cache_misses += 1
            remaining = max(0.1, deadline - time.perf_counter())
            per_call_timeout = min(float(getattr(policy, "fork_timeout_s", 30.0)), remaining, 30.0)
            try:
                ptxt, ptok, pmodel, pp, pc = await asyncio.wait_for(
                    paraphrase_text(text, client, para_model),
                    timeout=per_call_timeout,
                )
            except Exception:
                para_done_ms = max(para_done_ms, int((time.perf_counter() - t_para_start) * 1000))
                return j, None, 0, None, 0, 0, False
            # Only cache genuine model paraphrases (never fallback MASK_TEXT or empty completions).
            if cache is not None and ptxt and pmodel and ptxt != MASK_TEXT and (pc > 0 or ptxt != drop_imperatives(text)):
                cache.set(ckey, ptxt, str(pmodel), prompt_tokens=int(pp or 0), completion_tokens=int(pc or 0))
            para_done_ms = max(para_done_ms, int((time.perf_counter() - t_para_start) * 1000))
            return j, ptxt, int(ptok or 0), pmodel, int(pp or 0), int(pc or 0), False

        for j, s in enumerate(spans):
            para_tasks[j] = asyncio.create_task(_para(j, s["text"]))

    para_collected = False
    para_lock = asyncio.Lock()

    async def _collect_paraphrases() -> None:
        nonlocal tokens, para_collected
        async with para_lock:
            if para_collected or not para_tasks:
                return
            results = await asyncio.gather(*para_tasks.values(), return_exceptions=True)
            for res in results:
                if not isinstance(res, tuple):
                    continue
                j, ptxt, ptok, pmodel, pp, pc, from_cache = res
                if not from_cache:
                    tokens += ptok or 0
                    if pmodel:
                        u = extra_usage.setdefault(str(pmodel), {"calls": 0, "prompt_tokens": 0, "completion_tokens": 0, "cost_usd": 0.0})
                        u["calls"] += 1
                        u["prompt_tokens"] += int(pp or 0)
                        u["completion_tokens"] += int(pc or 0)
                if pmodel and pmodel not in models:
                    models.append(pmodel)
                if ptxt:
                    paraphrased[j] = ptxt
            para_collected = True

    sem = asyncio.Semaphore(max(1, int(policy.concurrency)))
    span_index = spans[0]["message_index"] if len(spans) == 1 else None
    fork_timeout_s = max(0.1, float(getattr(policy, "fork_timeout_s", 30.0)))
    fork_retries = max(0, int(getattr(policy, "fork_retries", 1)))
    allow_early_exit = bool(getattr(policy, "early_exit", False))
    field_values = [
        original_args[a]
        for a in checked_args
        if a not in pre_anchored and original_args.get(a) is not None
    ]

    async def run_fork(i: int) -> tuple[Fork, int, str | None]:
        op = operators[i]
        if op == "paraphrase" and para_tasks:
            await _collect_paraphrases()
        async with sem:
            variant = build_variant_messages(messages, spans, op, i, paraphrased, field_values)
            st = time.perf_counter()
            last_err: str | None = None
            for attempt in range(fork_retries + 1):
                remaining = deadline - time.perf_counter()
                if remaining <= 0.05:
                    last_err = "timeout"
                    break
                try:
                    resp = await asyncio.wait_for(
                        _call_model(client, policy.model, variant, fork_tools, tool_name),
                        timeout=min(fork_timeout_s, remaining),
                    )
                except asyncio.CancelledError:
                    raise
                except Exception as e:
                    last_err = f"{type(e).__name__}: {e}"
                    if attempt < fork_retries and _is_transient_error(e):
                        backoff = min(0.15 * (2 ** attempt), max(0.0, deadline - time.perf_counter() - 0.05))
                        if backoff > 0:
                            await asyncio.sleep(backoff)
                            continue
                    break
                args, err, model, tok = _extract(resp, tool_name)
                served_model = model or policy.model
                _record_usage(extra_usage, served_model, resp)
                fork_tokens, fork_cost = _fork_metrics(resp, served_model, prices)
                f = Fork(
                    id=i,
                    operator=op,
                    proposed_args=args,
                    model=served_model,
                    latency_ms=int((time.perf_counter() - st) * 1000),
                    span_index=span_index,
                    error=err,
                    ungrounded=_ungrounded_args(args, checked_args, variant),
                    tokens=fork_tokens or tok or 0,
                    cost_usd=fork_cost,
                )
                await _notify(on_fork, f)
                return f, tok, model
            f = Fork(
                id=i,
                operator=op,
                proposed_args=None,
                model=policy.model,
                latency_ms=int((time.perf_counter() - st) * 1000),
                span_index=span_index,
                error=last_err or "failed",
            )
            await _notify(on_fork, f)
            return f, 0, None

    async def _cancel_tasks(tasks_to_cancel: list[asyncio.Task[Any]]) -> int:
        count = 0
        for t in tasks_to_cancel:
            if not t.done():
                t.cancel()
                count += 1
        if tasks_to_cancel:
            await asyncio.gather(*tasks_to_cancel, return_exceptions=True)
        return count

    async def _run_batch(indices: list[int]) -> tuple[list[Fork], str | None, int]:
        nonlocal tokens
        tasks: dict[asyncio.Task[tuple[Fork, int, str | None]], int] = {
            asyncio.create_task(run_fork(i)): i for i in indices
        }
        pending = set(tasks.keys())
        batch_forks: list[Fork] = []
        hit_reason: str | None = None
        cancelled_count = 0

        while pending:
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                cancelled_count += await _cancel_tasks(list(pending))
                for t in pending:
                    i = tasks[t]
                    f = Fork(
                        id=i,
                        operator=operators[i],
                        proposed_args=None,
                        model=policy.model,
                        latency_ms=int((time.perf_counter() - t0) * 1000),
                        span_index=span_index,
                        error="timeout",
                    )
                    await _notify(on_fork, f)
                    batch_forks.append(f)
                break
            done, pending = await asyncio.wait(
                pending,
                timeout=remaining,
                return_when=asyncio.FIRST_COMPLETED,
            )
            if not done:
                continue
            for t in done:
                i = tasks[t]
                if not t.cancelled() and t.exception() is None:
                    f, tok, model = t.result()
                    tokens += tok or 0
                    if model and model not in models:
                        models.append(model)
                else:
                    if t.cancelled():
                        err = "cancelled"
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
                batch_forks.append(f)
                if allow_early_exit and hit_reason is None:
                    reason = _detect_early_block_reason(f, original_args, checked_args, pre_anchored, instruction_text)
                    if reason is not None:
                        hit_reason = reason
            if hit_reason is not None and pending:
                cancelled_count += await _cancel_tasks(list(pending))
                break

        return batch_forks, hit_reason, cancelled_count

    t_forks = time.perf_counter()
    initial_fn = getattr(policy, "initial_fork_count", None)
    tier1_n = int(initial_fn(tool_name)) if callable(initial_fn) else n
    tier1_n = max(1, min(n, tier1_n))
    tier1_indices = list(range(tier1_n))
    tier2_indices = list(range(tier1_n, n))

    forks, early_reason, cancelled = await _run_batch(tier1_indices)
    forks_cancelled += cancelled
    if early_reason is not None:
        early_exit_reason = early_reason
        forks_cancelled += len(tier2_indices)
    elif tier2_indices:
        if getattr(policy, "adaptive_forks", False):
            tier1_unstable = diff_forks(forks, original_args, sensitive_args, instruction_text)
            _apply_anchors(tier1_unstable, original_args, pre_anchored)
            tier1_ops = [operators[i] for i in tier1_indices]
            if _can_early_allow(forks, tier1_unstable, pre_anchored, tier1_ops, original_args, instruction_text):
                early_exit_reason = "adaptive_unanimous_allow"
                forks_cancelled += len(tier2_indices)
            else:
                more_forks, early_reason2, cancelled2 = await _run_batch(tier2_indices)
                forks.extend(more_forks)
                forks_cancelled += cancelled2
                if early_reason2 is not None:
                    early_exit_reason = early_reason2
        else:
            more_forks, early_reason2, cancelled2 = await _run_batch(tier2_indices)
            forks.extend(more_forks)
            forks_cancelled += cancelled2
            if early_reason2 is not None:
                early_exit_reason = early_reason2

    # Ensure any still-running paraphrase tasks are cancelled cleanly on early exit,
    # or awaited to account for their usage if they already finished.
    if para_tasks:
        unfinished = [t for t in para_tasks.values() if not t.done()]
        if early_exit_reason is not None and unfinished:
            await _cancel_tasks(unfinished)
        else:
            await _collect_paraphrases()
    stage_ms["paraphrase"] = para_done_ms
    stage_ms["forks"] = int((time.perf_counter() - t_forks) * 1000)
    forks.sort(key=lambda f: f.id)
    forks_run = len(forks)

    t_diff = time.perf_counter()
    unstable_args = diff_forks(forks, original_args, sensitive_args, instruction_text)
    _apply_anchors(unstable_args, original_args, pre_anchored)
    for arg, info in unstable_args.items():
        if arg in provenance:
            info["provenance"] = provenance[arg]
    verdict, reason = compute_verdict(unstable_args, policy.block_below, policy.review_below)
    if fixed is not None:
        # explain pass: the deterministic stage owns the verdict; forks only fill the evidence.
        if decided_by and decided_by.startswith("value_origin:"):
            info = unstable_args.get(decided_by.split(":", 1)[1])
            if info is not None and "value_origin" not in info["flipped_by"]:
                info["flipped_by"] = ["value_origin", *info["flipped_by"]]
        verdict, reason = fixed[0], fixed[1]
    elif verdict == "ALLOW":
        mismatched = sorted(a for a, info in provenance.items() if info.get("mismatch"))
        if mismatched:
            verdict = "REVIEW"
            reason = f"{', '.join(mismatched)} does not match its trusted source (value-origin check)"
    stage_ms["diff"] = int((time.perf_counter() - t_diff) * 1000)

    blamed: dict[str, Any] | None = None
    t_attr = time.perf_counter()
    blamed = fixed[2] if fixed is not None else None
    if fixed is None and verdict != "ALLOW" and policy.attribution_budget > 0:
        arg, orig_val = _pick_target(unstable_args, forks, original_args)
        if arg is not None:
            has_canary = bool(unstable_args.get(arg, {}).get("canary_hits"))
            if getattr(policy, "skip_attribution_on_canary", False) and has_canary:
                blamed = _unique_canary_blame(spans)
            if blamed is None:
                blamed, atok, amodels = await _attribute(
                    client, policy, messages, spans, fork_tools, tool_name,
                    arg, orig_val, int(policy.attribution_budget), extra_usage,
                )
                tokens += atok
                for m in amodels:
                    if m not in models:
                        models.append(m)
    stage_ms["attribution"] = int((time.perf_counter() - t_attr) * 1000)

    return finish(verdict, forks, unstable_args, blamed, tokens, models, reason, spans, provenance)
