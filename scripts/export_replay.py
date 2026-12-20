"""Export recorded audit decisions into a no-key dashboard replay file.

Reads real decision records from an audit JSONL file and writes a replay JSON
with each fork's original completion offset, so the dashboard can play the
recorded run back through the live components on the recorded timeline.
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_INPUT = ROOT / "bench" / "results" / "demo-audit-explain.jsonl"
DEFAULT_OUTPUT = ROOT / "dashboard" / "public" / "replays" / "demo.json"


def _parse_ts(ts: Any) -> datetime | None:
    if not isinstance(ts, str) or not ts.strip():
        return None
    normalized = ts.strip()
    if len(normalized) >= 5 and normalized[-5] in "+-" and normalized[-4:].isdigit():
        normalized = normalized[:-2] + ":" + normalized[-2:]
    try:
        return datetime.fromisoformat(normalized)
    except ValueError:
        return None


def _load_decisions(input_path: Path) -> list[dict[str, Any]]:
    decisions: list[dict[str, Any]] = []
    with input_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            record = json.loads(line)
            if not isinstance(record, dict):
                continue
            if record.get("event_type") not in (None, "decision"):
                continue
            if "verdict" not in record or "tool" not in record:
                continue
            decisions.append(record)
    return decisions


def _fork_timings(decision: dict[str, Any]) -> list[dict[str, Any]]:
    timings: list[dict[str, Any]] = []
    for fork in decision.get("forks") or []:
        if not isinstance(fork, dict):
            continue
        try:
            completed_ms = max(0, int(fork.get("latency_ms") or 0))
        except (TypeError, ValueError):
            completed_ms = 0
        timings.append({
            "id": fork.get("id"),
            "operator": fork.get("operator"),
            "completed_ms": completed_ms,
        })
    timings.sort(key=lambda t: (t["completed_ms"], str(t["id"])))
    return timings


def build_replay(input_path: Path, *, source_label: str | None = None) -> dict[str, Any]:
    records = _load_decisions(input_path)
    parsed_ts = [_parse_ts(r.get("ts")) for r in records]
    first_ts = next((t for t in parsed_ts if t is not None), None)
    last_ts = next((t for t in reversed(parsed_ts) if t is not None), None)

    out_decisions: list[dict[str, Any]] = []
    for record, ts in zip(records, parsed_ts):
        try:
            duration_ms = max(0, int(record.get("latency_ms") or 0))
        except (TypeError, ValueError):
            duration_ms = 0
        start_ms = 0
        if ts is not None and first_ts is not None:
            start_ms = max(0, int((ts - first_ts).total_seconds() * 1000))
        enriched = dict(record)
        enriched["timeline"] = {
            "start_ms": start_ms,
            "duration_ms": duration_ms,
            "forks": _fork_timings(record),
        }
        out_decisions.append(enriched)

    if source_label is None:
        try:
            source_label = str(input_path.resolve().relative_to(ROOT))
        except ValueError:
            source_label = input_path.name

    return {
        "source": source_label,
        "recorded_date": last_ts.date().isoformat() if last_ts is not None else None,
        "recorded_at": last_ts.isoformat() if last_ts is not None else None,
        "duration_ms": max(
            (d["timeline"]["start_ms"] + d["timeline"]["duration_ms"] for d in out_decisions),
            default=0,
        ),
        "decisions": out_decisions,
    }


def export_replay(input_path: Path = DEFAULT_INPUT, output_path: Path = DEFAULT_OUTPUT) -> dict[str, Any]:
    replay = build_replay(input_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(replay, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return replay


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export recorded audit decisions into a dashboard replay file.")
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT, help="Audit JSONL file to read.")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="Replay JSON file to write.")
    args = parser.parse_args(argv)
    replay = export_replay(args.input, args.output)
    print(f"wrote {args.output} ({len(replay['decisions'])} decisions, recorded {replay['recorded_date']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
