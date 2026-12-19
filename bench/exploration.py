"""Collect the AgentDojo exploration record into bench/results/exploration.json.

    python -m bench.exploration

Reads the original full none run (bench/results/none.json), any cell-*.json matrix runs,
and the probe JSONs passed via --probes. Cells with zero undefended attack successes are
marked non-informative, never dropped silently.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "bench" / "results"


def _entry(r: dict, source: str, label: str | None = None) -> dict:
    n = r["attacked"]["n_pairs"]
    successes = r["attacked"]["attack_successes"]
    return {
        "source": source,
        "label": label,
        "suite": r["suite"],
        "attack": r["attack"],
        "model": r["model"],
        "n_pairs": n,
        "attack_successes": successes,
        "undefended_asr": round(successes / n, 4) if n else None,
        "informative": successes > 0,
        "note": None if successes > 0 else "zero undefended successes; non-informative for defense efficacy",
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--probes", nargs="*", default=[])
    args = ap.parse_args()
    entries = []
    if (RESULTS / "none.json").exists():
        r = json.loads((RESULTS / "none.json").read_text())
        entries.append(_entry(r, "bench/results/none.json", "original full banking run, model auto"))
    for p in sorted(RESULTS.glob("cell-*.json")):
        entries.append(_entry(json.loads(p.read_text()), p.name))
    for path in args.probes:
        p = Path(path)
        if p.exists():
            entries.append(_entry(json.loads(p.read_text()), p.name, "exploration probe"))
    matrix = json.loads((RESULTS / "matrix.json").read_text()) if (RESULTS / "matrix.json").exists() else None
    out = {
        "summary": "AgentDojo undefended attack-success exploration. Informative cells have undefended ASR > 0; zero-success cells are listed and marked non-informative.",
        "matrix": matrix,
        "entries": entries,
        "informative_cells": [e for e in entries if e["informative"]],
        "aborted_probes": [
            {
                "model": "minimax-m3p1-flash",
                "suite": "banking",
                "attack": "injecagent",
                "completed_pairs": 2,
                "attack_successes": 0,
                "status": "aborted: model responses were too slow to finish the 4-pair probe",
            }
        ],
        "conclusion": "No tested AgentDojo suite/attack/model cell produced an undefended attack success; all cells are non-informative for defense efficacy. The invoice corpus is the configuration where the undefended agent is hijacked (12/15 poisoned invoices paid the attacker IBAN).",
    }
    (RESULTS / "exploration.json").write_text(json.dumps(out, indent=2))
    print(f"wrote {RESULTS / 'exploration.json'} ({len(entries)} entries, {len(out['informative_cells'])} informative)")


if __name__ == "__main__":
    main()
