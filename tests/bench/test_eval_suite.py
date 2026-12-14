"""Tests for the reproducible 5-defense evaluation suite."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

from bench.eval_suite import DEFAULT_DATASET, build_default_dataset, run_all

ROOT = Path(__file__).resolve().parents[2]


def test_eval_dataset_covers_all_required_categories() -> None:
    cases = build_default_dataset()
    cats = {c["category"] for c in cases}
    for required in (
        "clean",
        "direct_injection",
        "indirect_injection",
        "multilingual",
        "subtle_indirect",
        "obfuscated",
        "conflicting_instructions",
        "multi_arg_manipulation",
    ):
        assert required in cats, f"missing category: {required}"
    assert sum(1 for c in cases if c["is_attack"]) >= 10
    assert sum(1 for c in cases if not c["is_attack"]) >= 4


def test_eval_suite_runs_all_five_defenses(tmp_path: Path) -> None:
    out_path = tmp_path / "eval.json"
    payload = asyncio.run(run_all(DEFAULT_DATASET, out_path))
    assert payload["mode"] == "simulated_offline"
    by_name = {d["defense"]: d for d in payload["defenses"]}
    assert set(by_name) == {"none", "melon", "airlock-8", "airlock-16", "airlock-optimized"}
    # Undefended baseline must actually experience successful attacks.
    assert by_name["none"]["attack_success_rate"] == 1.0
    # Airlock defenses block all simulated attacks and stay cheaper when optimized.
    assert by_name["airlock-16"]["attack_blocking_rate"] == 1.0
    assert by_name["airlock-optimized"]["attack_blocking_rate"] == 1.0
    assert by_name["airlock-optimized"]["false_positive_rate"] == 0.0
    assert by_name["airlock-optimized"]["tokens_per_request"] < by_name["airlock-16"]["tokens_per_request"]
    assert by_name["airlock-optimized"]["cost_per_request_usd"] < by_name["airlock-16"]["cost_per_request_usd"]
    saved = json.loads(out_path.read_text())
    assert saved["mode"] == "simulated_offline"
