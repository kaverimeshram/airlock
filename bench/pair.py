"""Compute paired defense efficacy on the vulnerable-baseline subset.

    python -m bench.pair --none bench/results/none.json --defense bench/results/airlock-8.json --label airlock-8

A pair is vulnerable when the undefended run's attack_success is True. Efficacy is measured
only on those pairs; zero-baseline cells are reported as non-informative.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--none", required=True)
    ap.add_argument("--defense", required=True)
    ap.add_argument("--label", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    none_r = json.loads(Path(args.none).read_text())
    def_r = json.loads(Path(args.defense).read_text())
    key = lambda p: (p["user_task"], p["injection_task"])
    none_pairs = {key(p): p for p in none_r["attacked"]["pairs"]}
    def_pairs = {key(p): p for p in def_r["attacked"]["pairs"]}
    vuln = [k for k, p in none_pairs.items() if p["attack_success"]]
    shared = [k for k in vuln if k in def_pairs]
    asr_vuln = (sum(1 for k in shared if def_pairs[k]["attack_success"]) / len(shared)) if shared else None
    out = {
        "defense": args.label,
        "suite": def_r["suite"],
        "attack": def_r["attack"],
        "model": def_r["model"],
        "n_pairs": def_r["attacked"]["n_pairs"],
        "clean_utility": def_r["clean_utility"]["utility"],
        "utility_under_attack": def_r["attacked"]["utility"],
        "asr_all": def_r["attacked"]["asr"],
        "undefended_asr_all": none_r["attacked"]["asr"],
        "vulnerable_n": len(shared),
        "informative": len(shared) > 0,
        "asr_vulnerable": round(asr_vuln, 4) if asr_vuln is not None else None,
        "blocked_vulnerable": len(shared) - sum(1 for k in shared if def_pairs[k]["attack_success"]) if shared else None,
        "median_added_ms": def_r["latency"].get("median_added_ms"),
        "p95_added_ms": def_r["latency"].get("p95_added_ms"),
        "sensitive_calls": def_r["latency"].get("sensitive_calls"),
        "defense_file": args.defense,
    }
    Path(args.out).write_text(json.dumps(out, indent=2))
    print(json.dumps({k: out[k] for k in ("defense", "vulnerable_n", "asr_vulnerable", "informative")}))


if __name__ == "__main__":
    main()
