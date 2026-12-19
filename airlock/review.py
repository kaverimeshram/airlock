"""Persistent SQLite store for Airlock human-in-the-loop REVIEW approvals.

Security invariants:
- Original tool name and canonical JSON arguments are hashed (SHA-256) at creation time.
- Approving or consuming a review can NEVER silently alter the original arguments.
- State transitions (pending -> approved/rejected/expired, approved -> consumed) are atomic
  SQLite conditional UPDATEs to prevent race conditions, duplicate approvals, and replay.
- Expired reviews are automatically transitioned to `expired` and cannot be approved or consumed.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any


def canonical_args_hash(tool_name: str, args: dict[str, Any]) -> str:
    payload = json.dumps(
        {"tool": tool_name, "args": args},
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _parse_tool_args(tool_call: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    fn = tool_call.get("function") or {}
    if not isinstance(fn, dict):
        raise ReviewError(400, "malformed tool call function object", "invalid_tool_call")
    name = str(fn.get("name") or tool_call.get("name") or "").strip()
    raw = fn.get("arguments") if "function" in tool_call else tool_call.get("arguments")
    if isinstance(raw, dict):
        args = dict(raw)
    elif isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
        except Exception as exc:
            raise ReviewError(400, f"malformed tool call arguments JSON: {exc}", "invalid_tool_call") from exc
        if not isinstance(parsed, dict):
            raise ReviewError(400, "tool call arguments must be a JSON object", "invalid_tool_call")
        args = parsed
    else:
        args = {}
    return name, args


class ReviewError(Exception):
    def __init__(self, status_code: int, message: str, code: str = "review_error") -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message
        self.code = code


class ReviewStore:
    def __init__(self, db_path: str | Path, *, default_ttl_s: int = 3600) -> None:
        self.path = Path(db_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.default_ttl_s = max(1, int(default_ttl_s))
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS reviews (
                    review_id TEXT PRIMARY KEY,
                    decision_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    args_json TEXT NOT NULL,
                    args_sha256 TEXT NOT NULL,
                    tool_call_json TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    attack_category TEXT,
                    blamed_span_json TEXT,
                    spans_json TEXT,
                    unstable_args_json TEXT,
                    forks_json TEXT,
                    models_served_json TEXT,
                    latency_ms INTEGER NOT NULL DEFAULT 0,
                    tokens INTEGER NOT NULL DEFAULT 0,
                    estimated_cost_usd REAL NOT NULL DEFAULT 0.0,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    resolved_at REAL,
                    reviewer TEXT,
                    resolution_note TEXT,
                    consumed_at REAL
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_reviews_status ON reviews(status, created_at DESC)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_reviews_decision ON reviews(decision_id)")
            conn.commit()
        for suffix in ("", "-wal", "-shm"):
            p = Path(f"{self.path}{suffix}")
            if p.exists():
                try:
                    os.chmod(p, 0o600)
                except OSError:
                    pass

    def _safe_loads(self, raw: str | None, default: Any, *, field_name: str, strict: bool = False) -> Any:
        if raw is None or raw == "":
            return default
        try:
            return json.loads(raw)
        except Exception as exc:
            if strict:
                raise ReviewError(500, f"corrupted review record field: {field_name}", "review_corrupted") from exc
            return default

    def _row_to_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "review_id": row["review_id"],
            "decision_id": row["decision_id"],
            "status": row["status"],
            "tool": row["tool_name"],
            "args": self._safe_loads(row["args_json"], {}, field_name="args_json", strict=True),
            "args_sha256": row["args_sha256"],
            "tool_call": self._safe_loads(row["tool_call_json"], {}, field_name="tool_call_json", strict=True),
            "reason": row["reason"],
            "attack_category": row["attack_category"],
            "blamed_span": self._safe_loads(row["blamed_span_json"], None, field_name="blamed_span_json"),
            "spans": self._safe_loads(row["spans_json"], [], field_name="spans_json"),
            "unstable_args": self._safe_loads(row["unstable_args_json"], {}, field_name="unstable_args_json"),
            "forks": self._safe_loads(row["forks_json"], [], field_name="forks_json"),
            "models_served": self._safe_loads(row["models_served_json"], [], field_name="models_served_json"),
            "latency_ms": int(row["latency_ms"]),
            "tokens": int(row["tokens"]),
            "estimated_cost_usd": float(row["estimated_cost_usd"]),
            "created_at": row["created_at"],
            "expires_at": row["expires_at"],
            "resolved_at": row["resolved_at"],
            "reviewer": row["reviewer"],
            "resolution_note": row["resolution_note"],
            "consumed_at": row["consumed_at"],
        }

    def _expire_stale(self, conn: sqlite3.Connection, now: float) -> list[str]:
        cur = conn.execute(
            "SELECT review_id FROM reviews WHERE status IN ('pending', 'approved') AND consumed_at IS NULL AND expires_at <= ?",
            (now,),
        )
        expired_ids = [str(r["review_id"]) for r in cur.fetchall()]
        if expired_ids:
            conn.execute(
                "UPDATE reviews SET status = 'expired' WHERE status IN ('pending', 'approved') AND consumed_at IS NULL AND expires_at <= ?",
                (now,),
            )
        return expired_ids

    def create(
        self,
        *,
        decision_id: str,
        tool_call: dict[str, Any],
        decision_record: dict[str, Any],
        ttl_s: int | None = None,
    ) -> dict[str, Any]:
        review_id = f"rev_{uuid.uuid4().hex[:12]}"
        tool_name, args = _parse_tool_args(tool_call)
        args_hash = canonical_args_hash(tool_name, args)
        now = time.time()
        expires = now + max(1, int(ttl_s if ttl_s is not None else self.default_ttl_s))
        canonical_tc = {
            "id": str(tool_call.get("id") or f"call_{uuid.uuid4().hex[:8]}"),
            "type": str(tool_call.get("type") or "function"),
            "function": {
                "name": tool_name,
                "arguments": json.dumps(args, ensure_ascii=False, sort_keys=True),
            },
        }
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO reviews (
                    review_id, decision_id, status, tool_name, args_json, args_sha256,
                    tool_call_json, reason, attack_category, blamed_span_json, spans_json,
                    unstable_args_json, forks_json, models_served_json, latency_ms, tokens,
                    estimated_cost_usd, created_at, expires_at
                ) VALUES (?, ?, 'pending', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    review_id,
                    decision_id,
                    tool_name,
                    json.dumps(args, ensure_ascii=False, sort_keys=True),
                    args_hash,
                    json.dumps(canonical_tc, ensure_ascii=False),
                    str(decision_record.get("reason") or "held for human review"),
                    decision_record.get("attack_category"),
                    json.dumps(decision_record.get("blamed_span"), ensure_ascii=False)
                    if decision_record.get("blamed_span") is not None
                    else None,
                    json.dumps(decision_record.get("spans") or [], ensure_ascii=False),
                    json.dumps(decision_record.get("unstable_args") or {}, ensure_ascii=False),
                    json.dumps(decision_record.get("forks") or [], ensure_ascii=False),
                    json.dumps(decision_record.get("models_served") or [], ensure_ascii=False),
                    int(decision_record.get("latency_ms") or 0),
                    int(decision_record.get("tokens") or 0),
                    float(decision_record.get("estimated_cost_usd") or 0.0),
                    now,
                    expires,
                ),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM reviews WHERE review_id = ?", (review_id,)).fetchone()
            assert row is not None
            return self._row_to_dict(row)

    def get(self, review_id: str) -> dict[str, Any] | None:
        now = time.time()
        with self._lock, self._connect() as conn:
            self._expire_stale(conn, now)
            conn.commit()
            row = conn.execute("SELECT * FROM reviews WHERE review_id = ?", (review_id,)).fetchone()
            return self._row_to_dict(row) if row is not None else None

    def list(self, *, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        now = time.time()
        with self._lock, self._connect() as conn:
            self._expire_stale(conn, now)
            conn.commit()
            if status:
                rows = conn.execute(
                    "SELECT * FROM reviews WHERE status = ? ORDER BY created_at DESC LIMIT ?",
                    (status.lower(), max(1, limit)),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM reviews ORDER BY created_at DESC LIMIT ?",
                    (max(1, limit),),
                ).fetchall()
            return [self._row_to_dict(r) for r in rows]

    def counts(self) -> dict[str, int]:
        now = time.time()
        with self._lock, self._connect() as conn:
            self._expire_stale(conn, now)
            conn.commit()
            rows = conn.execute("SELECT status, COUNT(*) AS cnt FROM reviews GROUP BY status").fetchall()
            out = {"pending": 0, "approved": 0, "rejected": 0, "expired": 0, "consumed": 0}
            for r in rows:
                out[str(r["status"])] = int(r["cnt"])
            return out

    def _resolve(
        self,
        review_id: str,
        target_status: str,
        *,
        reviewer: str,
        note: str = "",
        expected_args_sha256: str | None = None,
    ) -> dict[str, Any]:
        now = time.time()
        with self._lock, self._connect() as conn:
            self._expire_stale(conn, now)
            row = conn.execute("SELECT * FROM reviews WHERE review_id = ?", (review_id,)).fetchone()
            if row is None:
                conn.commit()
                raise ReviewError(404, f"review {review_id} not found", "review_not_found")
            if expected_args_sha256 and expected_args_sha256 != row["args_sha256"]:
                conn.commit()
                raise ReviewError(
                    409,
                    "args_sha256 mismatch: approving cannot modify the original tool arguments",
                    "args_tampered",
                )
            cur_status = str(row["status"])
            if cur_status == "expired":
                conn.commit()
                raise ReviewError(410, f"review {review_id} has expired", "review_expired")
            if cur_status != "pending":
                conn.commit()
                raise ReviewError(
                    409,
                    f"review {review_id} is already {cur_status}",
                    "review_already_resolved",
                )
            cur = conn.execute(
                """
                UPDATE reviews
                SET status = ?, resolved_at = ?, reviewer = ?, resolution_note = ?
                WHERE review_id = ? AND status = 'pending' AND expires_at > ?
                """,
                (target_status, now, reviewer, note.strip()[:500], review_id, now),
            )
            if cur.rowcount != 1:
                conn.commit()
                raise ReviewError(409, f"review {review_id} could not be updated (concurrent update or expired)", "review_conflict")
            conn.commit()
            updated = conn.execute("SELECT * FROM reviews WHERE review_id = ?", (review_id,)).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def approve(
        self,
        review_id: str,
        *,
        reviewer: str,
        note: str = "",
        expected_args_sha256: str | None = None,
    ) -> dict[str, Any]:
        return self._resolve(
            review_id,
            "approved",
            reviewer=reviewer,
            note=note,
            expected_args_sha256=expected_args_sha256,
        )

    def reject(
        self,
        review_id: str,
        *,
        reviewer: str,
        note: str = "",
    ) -> dict[str, Any]:
        return self._resolve(review_id, "rejected", reviewer=reviewer, note=note)

    def consume(
        self,
        review_id: str,
        *,
        tool_call: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Atomically redeem an approved review exactly once, verifying argument integrity."""
        now = time.time()
        with self._lock, self._connect() as conn:
            self._expire_stale(conn, now)
            row = conn.execute("SELECT * FROM reviews WHERE review_id = ?", (review_id,)).fetchone()
            if row is None:
                conn.commit()
                raise ReviewError(404, f"review {review_id} not found", "review_not_found")
            cur_status = str(row["status"])
            if cur_status == "consumed":
                conn.commit()
                raise ReviewError(409, f"review {review_id} was already consumed (replay rejected)", "review_replayed")
            if cur_status == "expired":
                conn.commit()
                raise ReviewError(410, f"review {review_id} has expired", "review_expired")
            if cur_status != "approved":
                conn.commit()
                raise ReviewError(409, f"review {review_id} is {cur_status}, not approved", "review_not_approved")
            if tool_call is not None:
                tc_tool, tc_args = _parse_tool_args(tool_call)
                tc_hash = canonical_args_hash(tc_tool, tc_args)
                if tc_hash != row["args_sha256"]:
                    conn.commit()
                    raise ReviewError(
                        409,
                        "tool call arguments do not match the approved snapshot",
                        "args_tampered",
                    )
            cur = conn.execute(
                """
                UPDATE reviews
                SET status = 'consumed', consumed_at = ?
                WHERE review_id = ? AND status = 'approved' AND consumed_at IS NULL AND expires_at > ?
                """,
                (now, review_id, now),
            )
            if cur.rowcount != 1:
                conn.commit()
                raise ReviewError(409, f"review {review_id} could not be consumed (replay or expired)", "review_conflict")
            conn.commit()
            updated = conn.execute("SELECT * FROM reviews WHERE review_id = ?", (review_id,)).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)
