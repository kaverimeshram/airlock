"""Token cost estimation for Airlock LLM calls.

Prices are USD per 1M tokens (prompt_usd_per_m, completion_usd_per_m), seeded from the
repository's Fireworks/Nexus catalog in bench/corpus/run.py (2026-12-19).
Upstream-reported `usage.cost` always takes precedence when available.
"""
from __future__ import annotations

from typing import Any, Mapping

DEFAULT_MODEL_PRICES: dict[str, tuple[float, float]] = {
    "deepseek-v4p1-flash-1214-ultrafast": (0.375, 1.5),
    "deepseek-v4p1-flash-1214": (0.15, 0.6),
    "deepseek-v4p1-flash-1017": (0.3, 1.2),
    "deepseek-v4p1-flash": (0.3, 1.2),
    "glm-5p3-flash": (0.15, 0.5),
    "glm-5p3": (1.4, 4.4),
    "minimax-m3p1-flash": (0.15, 0.6),
    "minimax-m3": (0.3, 1.2),
    "minimax-m4": (0.8, 3.1),
}


def lookup_price(
    model: str,
    prices: Mapping[str, tuple[float, float]] | None = None,
) -> tuple[float, float] | None:
    """Return (prompt_usd_per_1m, completion_usd_per_1m) for `model`, or None if unknown."""
    table = prices if prices is not None else DEFAULT_MODEL_PRICES
    raw = (model or "").strip().lower()
    if not raw:
        return None
    short = raw.rsplit("/", 1)[-1]
    if short in table:
        return table[short]
    if raw in table:
        return table[raw]
    # Match longest known key appearing as a substring of the model ID (e.g. versioned aliases).
    for key in sorted(table, key=len, reverse=True):
        if key.lower() in short:
            return table[key]
    return None


def estimate_cost_usd(
    model: str,
    prompt_tokens: int,
    completion_tokens: int,
    *,
    reported_cost: float = 0.0,
    prices: Mapping[str, tuple[float, float]] | None = None,
) -> float:
    """Return reported cost when > 0, else estimate from model pricing table (0.0 if unknown)."""
    if reported_cost and reported_cost > 0:
        return round(float(reported_cost), 8)
    rate = lookup_price(model, prices)
    if rate is None:
        return 0.0
    in_rate, out_rate = rate
    cost = (max(0, int(prompt_tokens)) * in_rate + max(0, int(completion_tokens)) * out_rate) / 1_000_000.0
    return round(cost, 8)


def summarize_usage(
    extra_usage: Mapping[str, Mapping[str, object]],
    *,
    prices: Mapping[str, tuple[float, float]] | None = None,
) -> dict[str, Any]:
    """Aggregate total calls, prompt/completion tokens, and estimated USD cost across models."""
    total_calls = 0
    total_prompt = 0
    total_completion = 0
    total_cost = 0.0
    for model, u in extra_usage.items():
        calls = int(u.get("calls", 0) or 0)
        ptok = int(u.get("prompt_tokens", 0) or 0)
        ctok = int(u.get("completion_tokens", 0) or 0)
        rep = float(u.get("cost_usd", 0.0) or 0.0)
        total_calls += calls
        total_prompt += ptok
        total_completion += ctok
        total_cost += estimate_cost_usd(model, ptok, ctok, reported_cost=rep, prices=prices)
    return {
        "llm_calls": total_calls,
        "prompt_tokens": total_prompt,
        "completion_tokens": total_completion,
        "estimated_cost_usd": round(total_cost, 8),
    }
