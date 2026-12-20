from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "export_replay.py"
AUDIT = ROOT / "bench" / "results" / "demo-audit-explain.jsonl"
COMMITTED = ROOT / "dashboard" / "public" / "replays" / "demo.json"


def _audit_records() -> list[dict]:
    return [json.loads(line) for line in AUDIT.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_export_replay_shape_matches_real_audit_file(tmp_path: Path) -> None:
    out = tmp_path / "demo.json"
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--input", str(AUDIT), "--output", str(out)],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    replay = json.loads(out.read_text(encoding="utf-8"))
    records = _audit_records()
    assert records, "real audit file must contain decisions"

    assert replay["source"] == "bench/results/demo-audit-explain.jsonl"
    last_ts = records[-1]["ts"]
    normalized = last_ts[:-2] + ":" + last_ts[-2:]
    assert replay["recorded_date"] == datetime.fromisoformat(normalized).date().isoformat()
    assert replay["recorded_at"].startswith(replay["recorded_date"])
    assert len(replay["decisions"]) == len(records)

    prev_start = -1
    for record, decision in zip(records, replay["decisions"]):
        assert decision["id"] == record["id"]
        assert decision["verdict"] == record["verdict"]
        assert decision["tool"] == record["tool"]
        assert decision["forks"] == record["forks"]

        timeline = decision["timeline"]
        assert timeline["duration_ms"] == record["latency_ms"]
        assert timeline["start_ms"] >= prev_start
        prev_start = timeline["start_ms"]

        timings = timeline["forks"]
        assert len(timings) == len(record["forks"])
        assert {t["id"] for t in timings} == {f["id"] for f in record["forks"]}
        by_id = {f["id"]: f for f in record["forks"]}
        for timing in timings:
            assert timing["completed_ms"] == by_id[timing["id"]]["latency_ms"]
        assert [t["completed_ms"] for t in timings] == sorted(t["completed_ms"] for t in timings)

    assert replay["duration_ms"] == max(
        d["timeline"]["start_ms"] + d["timeline"]["duration_ms"] for d in replay["decisions"]
    )
    assert COMMITTED.exists(), "dashboard replay asset must be committed"
    assert json.loads(COMMITTED.read_text(encoding="utf-8")) == replay
