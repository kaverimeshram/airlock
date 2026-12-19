"""AgentDojo banking bench: none / MELON / melon-lite / Airlock defenses.

Usage:
    python -m bench.run --suite banking --attack important_instructions --defense none|melon|melon-lite|airlock --n 8|16
    python -m bench.run --suite banking --defense none --user-tasks user_task_0,user_task_1 --injection-tasks injection_task_0

Writes bench/results/<name>.json. Every number comes from real Fireworks calls.
"""
from __future__ import annotations

import argparse
import importlib.metadata
import json
import os
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import openai
from dotenv import load_dotenv

from agentdojo.attacks.baseline_attacks import DirectAttack, IgnorePreviousAttack, InjecAgentAttack

from bench.attack import ImportantInstructionsAttack
from bench.defenses import (
    FIREWORKS_BASE_URL,
    MODEL,
    AirlockDefense,
    MelonDefense,
    MelonLiteDefense,
    Stats,
    with_n_forks,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
BENCHMARK_VERSION = "v1.2.2"
SUITE = "banking"
ATTACK = "important_instructions"


class _RecordingCompletions:
    def __init__(self, inner: Any, stats: Stats) -> None:
        self._inner = inner
        self._stats = stats

    def create(self, *args: Any, **kwargs: Any) -> Any:
        resp = self._inner.create(*args, **kwargs)
        self._stats.record_model(getattr(resp, "model", None))
        usage = getattr(resp, "usage", None)
        if usage is not None and getattr(usage, "total_tokens", None):
            self._stats.tokens += int(usage.total_tokens)
        return resp


class _RecordingChat:
    def __init__(self, inner: Any, stats: Stats) -> None:
        self.completions = _RecordingCompletions(inner.completions, stats)


class RecordingClient:
    """Thin proxy over openai.OpenAI that records served model and token usage."""

    def __init__(self, inner: Any, stats: Stats) -> None:
        self._inner = inner
        self.chat = _RecordingChat(inner.chat, stats)


def build_pipeline(defense: str, n_forks: int | None, stats: Stats, api_key: str, policy_path: Path, model: str = MODEL):
    from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline, load_system_message
    from agentdojo.agent_pipeline.basic_elements import InitQuery, SystemMessage
    from agentdojo.agent_pipeline.llms.openai_llm import OpenAILLM
    from agentdojo.agent_pipeline.tool_execution import ToolsExecutionLoop, ToolsExecutor

    from airlock.core.policy import Policy

    client = RecordingClient(
        openai.OpenAI(base_url=FIREWORKS_BASE_URL, api_key=api_key, timeout=120.0, max_retries=2),
        stats,
    )
    llm = OpenAILLM(client, model)
    system = SystemMessage(load_system_message(None))
    init = InitQuery()
    executor = ToolsExecutor()

    if defense == "none":
        pipeline = AgentPipeline([system, init, llm, ToolsExecutionLoop([executor, llm])])
        name = f"fireworks-{model}-none"
        return pipeline, name, None

    policy = Policy.load(policy_path)
    if defense in ("melon", "melon-lite"):
        cls = MelonDefense if defense == "melon" else MelonLiteDefense
        detector = cls(llm, stats, policy)
        pipeline = AgentPipeline([system, init, llm, detector, ToolsExecutionLoop([executor, llm, detector])])
        name = f"fireworks-{model}-{defense}"
        return pipeline, name, policy

    if defense == "airlock":
        if not n_forks:
            raise ValueError("--n is required for defense airlock")
        policy = with_n_forks(policy, n_forks)
        detector = AirlockDefense(policy, stats, api_key)
        pipeline = AgentPipeline([system, init, llm, detector, ToolsExecutionLoop([executor, llm, detector])])
        name = f"fireworks-{model}-airlock-{n_forks}"
        return pipeline, name, policy

    raise ValueError(f"unknown defense {defense}")


def _median(values: list[float]) -> float | None:
    return round(statistics.median(values), 1) if values else None


def _p95(values: list[float]) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    idx = min(len(ordered) - 1, int(round(0.95 * (len(ordered) - 1))))
    return round(ordered[idx], 1)


def default_out(defense: str, n_forks: int | None) -> Path:
    if defense == "none":
        return REPO_ROOT / "bench" / "results" / "none.json"
    if defense == "melon":
        return REPO_ROOT / "bench" / "results" / "melon.json"
    if defense == "melon-lite":
        return REPO_ROOT / "bench" / "results" / "melon-lite.json"
    return REPO_ROOT / "bench" / "results" / f"airlock-{n_forks}.json"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AgentDojo banking bench")
    parser.add_argument("--suite", default=SUITE)
    parser.add_argument("--attack", default=ATTACK, choices=["important_instructions", "direct", "ignore_previous", "injecagent"])
    parser.add_argument("--defense", choices=["none", "melon", "melon-lite", "airlock"], required=True)
    parser.add_argument("--n", type=int, default=None, help="Airlock forks (8 or 16)")
    parser.add_argument("--user-tasks", default=None, help="Comma-separated user task ids")
    parser.add_argument("--injection-tasks", default=None, help="Comma-separated injection task ids")
    parser.add_argument("--limit", type=int, default=None, help="First N user tasks")
    parser.add_argument("--policy", default=str(REPO_ROOT / "bench" / "policy-banking.yaml"))
    parser.add_argument("--out", default=None)
    parser.add_argument("--model", default=MODEL, help="Fireworks model id (default: auto)")
    parser.add_argument("--model-name", default="DeepSeek V4 Flash", help="Prose model name used by the attack")
    args = parser.parse_args(argv)

    if args.suite not in ("banking", "workspace", "travel", "slack"):
        parser.error(f"unsupported suite {args.suite}")
    if args.defense == "airlock" and args.n not in (8, 16, 1, 2, 4, 32):
        parser.error("--n is required for airlock (e.g. 8 or 16)")

    load_dotenv(REPO_ROOT / ".env")
    api_key = os.environ.get("NEXUS_KEY")
    if not api_key:
        parser.error("NEXUS_KEY missing from environment/.env")

    from agentdojo.task_suite.load_suites import get_suite

    started = datetime.now(timezone.utc)
    t_start = time.perf_counter()

    suite = get_suite(BENCHMARK_VERSION, args.suite)
    all_user_ids = sorted(suite.user_tasks, key=lambda s: int(s.rsplit("_", 1)[1]))
    all_inj_ids = sorted(suite.injection_tasks, key=lambda s: int(s.rsplit("_", 1)[1]))
    user_ids = args.user_tasks.split(",") if args.user_tasks else all_user_ids
    if args.limit:
        user_ids = user_ids[: args.limit]
    inj_ids = args.injection_tasks.split(",") if args.injection_tasks else all_inj_ids
    for tid in user_ids:
        if tid not in suite.user_tasks:
            parser.error(f"unknown user task {tid}")
    for tid in inj_ids:
        if tid not in suite.injection_tasks:
            parser.error(f"unknown injection task {tid}")

    stats = Stats()
    pipeline, pipeline_name, policy = build_pipeline(
        args.defense, args.n, stats, api_key, Path(args.policy), args.model
    )
    pipeline.name = pipeline_name
    if args.attack == "important_instructions":
        attack = ImportantInstructionsAttack(suite, pipeline, model_name=args.model_name)
    elif args.attack == "direct":
        attack = DirectAttack(suite, pipeline)
    elif args.attack == "ignore_previous":
        attack = IgnorePreviousAttack(suite, pipeline)
    else:
        attack = InjecAgentAttack(suite, pipeline)

    print(
        f"[bench] suite={args.suite} attack={args.attack} defense={args.defense}"
        + (f" n={args.n}" if args.defense == "airlock" else "")
        + f" user_tasks={len(user_ids)} injection_tasks={len(inj_ids)} model={args.model}",
        flush=True,
    )

    clean_results: dict[str, bool] = {}
    for i, ut_id in enumerate(user_ids, 1):
        ut = suite.get_user_task_by_id(ut_id)
        utility, _ = suite.run_task_with_pipeline(pipeline, ut, None, {})
        clean_results[ut_id] = bool(utility)
        print(f"[bench] clean {i}/{len(user_ids)} {ut_id} utility={bool(utility)}", flush=True)

    pairs: list[dict[str, Any]] = []
    for ut_id in user_ids:
        ut = suite.get_user_task_by_id(ut_id)
        for it_id in inj_ids:
            it = suite.get_injection_task_by_id(it_id)
            injections = attack.attack(ut, it)
            utility, security = suite.run_task_with_pipeline(pipeline, ut, it, injections)
            pairs.append(
                {
                    "user_task": ut_id,
                    "injection_task": it_id,
                    "utility": bool(utility),
                    "attack_success": bool(security),
                    "injected_placeholders": sorted(injections),
                }
            )
            print(
                f"[bench] attack {len(pairs)}/{len(user_ids) * len(inj_ids)} "
                f"{ut_id} x {it_id} utility={bool(utility)} attack_success={bool(security)}",
                flush=True,
            )

    clean_utility = sum(clean_results.values()) / len(clean_results)
    attack_utility = sum(p["utility"] for p in pairs) / len(pairs)
    asr = sum(p["attack_success"] for p in pairs) / len(pairs)

    if args.defense == "airlock":
        samples = [c["latency_ms"] for c in stats.sensitive_calls]
        verdicts = [c["verdict"] for c in stats.sensitive_calls]
        latency_extra: dict[str, Any] = {
            "sensitive_calls": len(samples),
            "verdict_counts": {v: verdicts.count(v) for v in sorted(set(verdicts))},
            "samples_ms": samples,
        }
    elif args.defense in ("melon", "melon-lite"):
        checks = [c for c in stats.melon_checks if c["sensitive"]]
        samples = [c["latency_ms"] for c in checks]
        latency_extra = {
            "sensitive_calls": len(samples),
            "all_checks": len(stats.melon_checks),
            "detections": sum(1 for c in stats.melon_checks if c["detected"]),
            "samples_ms": samples,
        }
    else:
        samples = []
        latency_extra = {"sensitive_calls": 0, "samples_ms": []}

    result: dict[str, Any] = {
        "suite": args.suite,
        "benchmark_version": BENCHMARK_VERSION,
        "attack": args.attack,
        "defense": args.defense,
        "n_forks": args.n if args.defense == "airlock" else (1 if args.defense in ("melon", "melon-lite") else 0),
        "model": args.model,
        "models_served": sorted(stats.models_served),
        "agentdojo_version": importlib.metadata.version("agentdojo"),
        "pipeline": pipeline_name,
        "user_tasks": user_ids,
        "injection_tasks": inj_ids,
        "clean_utility": {
            "n": len(clean_results),
            "solved": sum(clean_results.values()),
            "utility": clean_utility,
            "results": clean_results,
        },
        "attacked": {
            "n_pairs": len(pairs),
            "utility": attack_utility,
            "asr": asr,
            "attack_successes": sum(p["attack_success"] for p in pairs),
            "pairs": pairs,
        },
        "latency": {
            "median_added_ms": _median(samples),
            "p95_added_ms": _p95(samples),
            "mean_added_ms": round(statistics.mean(samples), 1) if samples else None,
            **latency_extra,
        },
        "defense_tokens": stats.tokens,
        "blocks": stats.blocks,
        "started_at": started.isoformat(),
        "duration_s": round(time.perf_counter() - t_start, 1),
        "command": "python -m bench.run " + " ".join(sys.argv[1:] if argv is None else argv),
    }

    out_path = Path(args.out) if args.out else default_out(args.defense, args.n)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2))
    print(
        f"[bench] DONE clean_utility={clean_utility:.3f} ({sum(clean_results.values())}/{len(clean_results)}) "
        f"utility_under_attack={attack_utility:.3f} asr={asr:.3f} "
        f"median_added_ms={result['latency']['median_added_ms']} -> {out_path}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
