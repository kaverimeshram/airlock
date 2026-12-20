"""Append-only, hash-chained JSONL audit log for Airlock decisions and review events."""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64


def _canonical_json(obj: dict[str, Any]) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _compute_entry_hash(prev_hash: str, record: dict[str, Any]) -> str:
    # The receipt carries the audit hash it commits to, so it is excluded from the entry hash
    # input (the same way entry_hash itself is) to keep the chain non-circular.
    payload = {k: v for k, v in record.items() if k not in ("entry_hash", "receipt")}
    h = hashlib.sha256()
    h.update(prev_hash.encode("utf-8"))
    h.update(b"\n")
    h.update(_canonical_json(payload).encode("utf-8"))
    return h.hexdigest()


def compute_entry_hash(prev_hash: str, record: dict[str, Any]) -> str:
    return _compute_entry_hash(prev_hash, record)


class AuditLog:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._last_hash: str | None = None

    def _current_last_hash(self) -> str:
        if self._last_hash is not None:
            return self._last_hash
        if not self.path.exists():
            self._last_hash = GENESIS_HASH
            return self._last_hash
        last_line = ""
        with self.path.open(encoding="utf-8") as fh:
            for line in fh:
                s = line.strip()
                if s:
                    last_line = s
        if not last_line:
            self._last_hash = GENESIS_HASH
            return self._last_hash
        try:
            rec = json.loads(last_line)
            self._last_hash = str(rec.get("entry_hash") or GENESIS_HASH)
        except json.JSONDecodeError:
            self._last_hash = GENESIS_HASH
        return self._last_hash

    def append(
        self,
        record: dict[str, Any],
        *,
        receipt_builder: Any | None = None,
    ) -> dict[str, Any]:
        entry = dict(record)
        entry.setdefault("event_type", "decision")
        entry.setdefault("ts", time.strftime("%Y-%m-%dT%H:%M:%S%z"))
        with self._lock:
            prev = self._current_last_hash()
            entry["prev_hash"] = prev
            entry["entry_hash"] = _compute_entry_hash(prev, entry)
            if receipt_builder is not None:
                entry["receipt"] = receipt_builder(entry, prev, entry["entry_hash"])
            line = json.dumps(entry, ensure_ascii=False)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass
            self._last_hash = entry["entry_hash"]
        return entry

    def read_all(self, *, decisions_only: bool = False) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        out: list[dict[str, Any]] = []
        with self._lock, self.path.open(encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    # a torn trailing line from a hard kill is not a record
                    continue
                if decisions_only and rec.get("event_type", "decision") != "decision":
                    continue
                out.append(rec)
        return out

    def get(self, decision_id: str) -> dict[str, Any] | None:
        for rec in reversed(self.read_all(decisions_only=True)):
            if rec.get("id") == decision_id:
                return rec
        return None

    def query(
        self,
        *,
        limit: int = 100,
        verdict: str | None = None,
        tool: str | None = None,
        event_type: str | None = None,
        attack_category: str | None = None,
        search: str | None = None,
    ) -> list[dict[str, Any]]:
        records = self.read_all()
        records.reverse()
        v_filter = verdict.upper() if verdict else None
        t_filter = tool.lower() if tool else None
        e_filter = event_type.lower() if event_type else None
        c_filter = attack_category.lower() if attack_category else None
        q_filter = search.lower() if search else None
        out: list[dict[str, Any]] = []
        for rec in records:
            if e_filter and str(rec.get("event_type", "decision")).lower() != e_filter:
                continue
            if v_filter and str(rec.get("verdict", "")).upper() != v_filter:
                continue
            if t_filter and str(rec.get("tool", "")).lower() != t_filter:
                continue
            if c_filter and str(rec.get("attack_category", "")).lower() != c_filter:
                continue
            if q_filter:
                haystack = f"{rec.get('id', '')} {rec.get('tool', '')} {rec.get('reason', '')} {rec.get('verdict', '')} {rec.get('attack_category', '')}".lower()
                if q_filter not in haystack:
                    continue
            out.append(rec)
            if len(out) >= max(1, limit):
                break
        return out

    def verify_chain(self) -> dict[str, Any]:
        """Verify SHA-256 hash chaining across all records in the audit log."""
        if not self.path.exists():
            return {"valid": True, "checked": 0, "legacy_unhashed": 0, "error": None}
        prev = GENESIS_HASH
        checked = 0
        legacy = 0
        with self._lock, self.path.open(encoding="utf-8") as fh:
            for line_no, raw in enumerate(fh, start=1):
                line = raw.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    return {
                        "valid": False,
                        "checked": checked,
                        "legacy_unhashed": legacy,
                        "error": f"malformed JSON at line {line_no}",
                    }
                if "entry_hash" not in rec or "prev_hash" not in rec:
                    if checked > 0:
                        return {
                            "valid": False,
                            "checked": checked,
                            "legacy_unhashed": legacy,
                            "error": f"unhashed record after hash-chained record at line {line_no}",
                        }
                    legacy += 1
                    continue
                if rec.get("prev_hash") != prev:
                    return {
                        "valid": False,
                        "checked": checked,
                        "legacy_unhashed": legacy,
                        "error": f"prev_hash mismatch at line {line_no}",
                    }
                expected = _compute_entry_hash(prev, rec)
                if rec.get("entry_hash") != expected:
                    return {
                        "valid": False,
                        "checked": checked,
                        "legacy_unhashed": legacy,
                        "error": f"entry_hash mismatch at line {line_no}",
                    }
                prev = expected
                checked += 1
        return {"valid": True, "checked": checked, "legacy_unhashed": legacy, "error": None}
