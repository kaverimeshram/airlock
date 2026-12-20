"""Signed decision receipts: canonical payloads, Ed25519 signatures, and audit verification."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from airlock.audit import GENESIS_HASH, compute_entry_hash
from airlock.signing import SigningKey, b64url_decode, b64url_encode, verify

RECEIPT_ALGORITHM = "ed25519"
PAYLOAD_FIELDS = (
    "decision_id",
    "ts",
    "tool",
    "args_hash",
    "verdict",
    "reason",
    "decided_by",
    "policy_version",
    "audit_prev_hash",
    "audit_hash",
)


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def canonical_args_hash(args: Any) -> str:
    payload = args if isinstance(args, dict) else {}
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def encode_compact(payload: dict[str, Any], signature: bytes) -> str:
    payload_b64 = b64url_encode(canonical_json(payload).encode("utf-8"))
    sig_b64 = b64url_encode(signature)
    return f"{payload_b64}.{sig_b64}"


def decode_compact(token: str) -> tuple[dict[str, Any], bytes]:
    parts = token.strip().split(".")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise ValueError("compact receipt must have payload.signature segments")
    payload_raw = b64url_decode(parts[0])
    payload = json.loads(payload_raw.decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("compact receipt payload must be a JSON object")
    signature = b64url_decode(parts[1])
    if len(signature) != 64:
        raise ValueError("compact receipt signature must be 64 bytes")
    return payload, signature


def build_payload(entry: dict[str, Any], prev_hash: str, audit_hash: str) -> dict[str, Any]:
    return {
        "decision_id": entry.get("id"),
        "ts": entry.get("ts"),
        "tool": entry.get("tool"),
        "args_hash": canonical_args_hash(entry.get("args")),
        "verdict": entry.get("verdict"),
        "reason": entry.get("reason") or "",
        "decided_by": entry.get("decided_by"),
        "policy_version": entry.get("policy_version") or "",
        "audit_prev_hash": prev_hash,
        "audit_hash": audit_hash,
    }


def build_receipt(
    key: SigningKey,
    entry: dict[str, Any],
    prev_hash: str,
    audit_hash: str,
) -> dict[str, Any]:
    payload = build_payload(entry, prev_hash, audit_hash)
    signature = key.sign(canonical_json(payload).encode("utf-8"))
    return {
        "algorithm": RECEIPT_ALGORITHM,
        "payload": payload,
        "signature": b64url_encode(signature),
        "compact": encode_compact(payload, signature),
    }


def _normalize_receipt(receipt: Any) -> tuple[dict[str, Any] | None, bytes | None, str | None]:
    if isinstance(receipt, str):
        try:
            payload, signature = decode_compact(receipt)
        except Exception as exc:
            return None, None, f"invalid compact receipt: {exc}"
        return payload, signature, None
    if not isinstance(receipt, dict):
        return None, None, "receipt must be an object or compact string"
    if "payload" not in receipt and isinstance(receipt.get("compact"), str):
        try:
            payload, signature = decode_compact(receipt["compact"])
        except Exception as exc:
            return None, None, f"invalid compact receipt: {exc}"
        return payload, signature, None
    payload = receipt.get("payload")
    if not isinstance(payload, dict):
        return None, None, "receipt payload missing"
    sig_raw = receipt.get("signature")
    if not isinstance(sig_raw, str) or not sig_raw.strip():
        return None, None, "receipt signature missing"
    try:
        signature = b64url_decode(sig_raw.strip())
    except Exception as exc:
        return None, None, f"invalid receipt signature encoding: {exc}"
    if len(signature) != 64:
        return None, None, "receipt signature must be 64 bytes"
    return payload, signature, None


def verify_receipt(
    receipt: Any,
    public_key: bytes,
    *,
    record: dict[str, Any] | None = None,
) -> tuple[bool, str | None]:
    if isinstance(receipt, dict):
        algo = receipt.get("algorithm")
        if algo is not None and str(algo).lower() != RECEIPT_ALGORITHM:
            return False, f"unsupported receipt algorithm: {algo}"
    payload, signature, err = _normalize_receipt(receipt)
    if err is not None or payload is None or signature is None:
        return False, err or "invalid receipt"
    missing = [k for k in PAYLOAD_FIELDS if k not in payload]
    if missing:
        return False, f"receipt payload missing fields: {', '.join(missing)}"
    if not isinstance(payload.get("args_hash"), str) or len(payload["args_hash"]) != 64:
        return False, "receipt args_hash must be a 64-character sha256 hex digest"
    for hash_field in ("audit_prev_hash", "audit_hash"):
        value = payload.get(hash_field)
        if not isinstance(value, str) or len(value) != 64:
            return False, f"receipt {hash_field} must be a 64-character sha256 hex digest"
    message = canonical_json(payload).encode("utf-8")
    if not verify(public_key, message, signature):
        return False, "signature verification failed"
    if record is not None:
        expected = build_payload(record, str(record.get("prev_hash") or ""), str(record.get("entry_hash") or ""))
        for field in PAYLOAD_FIELDS:
            if payload.get(field) != expected.get(field):
                return False, f"receipt {field} does not match audit record"
    return True, None


def verify_receipt_input(text: str, public_key: bytes) -> tuple[str, bool, str | None]:
    stripped = text.strip()
    label = "receipt"
    receipt: Any
    try:
        parsed = json.loads(stripped)
    except Exception:
        parsed = stripped
    if isinstance(parsed, dict) and isinstance(parsed.get("receipt"), dict):
        parsed = parsed["receipt"]
    receipt = parsed
    payload, _signature, _err = _normalize_receipt(receipt)
    if payload and isinstance(payload.get("decision_id"), str):
        label = payload["decision_id"]
    ok, error = verify_receipt(receipt, public_key)
    return label, ok, error


def verify_audit_text(text: str, public_key: bytes) -> tuple[list[dict[str, Any]], bool]:
    results: list[dict[str, Any]] = []
    chain_valid = True
    prev = GENESIS_HASH
    for line_no, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except Exception:
            chain_valid = False
            results.append({
                "decision_id": f"line:{line_no}",
                "ok": False,
                "error": f"malformed JSON at line {line_no}",
                "is_decision": True,
            })
            continue
        if not isinstance(rec, dict):
            chain_valid = False
            results.append({
                "decision_id": f"line:{line_no}",
                "ok": False,
                "error": f"record at line {line_no} is not a JSON object",
                "is_decision": True,
            })
            continue
        event_type = str(rec.get("event_type", "decision"))
        is_decision = event_type == "decision"
        label = str(rec.get("id") or rec.get("review_id") or f"line:{line_no}")
        chain_error: str | None = None
        if "entry_hash" not in rec or "prev_hash" not in rec:
            chain_error = f"missing hash fields at line {line_no}"
        elif rec.get("prev_hash") != prev:
            chain_error = f"prev_hash mismatch at line {line_no}"
        else:
            expected = compute_entry_hash(prev, rec)
            if rec.get("entry_hash") != expected:
                chain_error = f"entry_hash mismatch at line {line_no}"
        if chain_error is not None:
            chain_valid = False
        if is_decision:
            if chain_error is not None:
                results.append({"decision_id": label, "ok": False, "error": chain_error, "is_decision": True})
            else:
                receipt = rec.get("receipt")
                if not isinstance(receipt, dict):
                    results.append({
                        "decision_id": label,
                        "ok": False,
                        "error": "decision record has no receipt",
                        "is_decision": True,
                    })
                else:
                    ok, err = verify_receipt(receipt, public_key, record=rec)
                    results.append({"decision_id": label, "ok": ok, "error": err, "is_decision": True})
        elif chain_error is not None:
            results.append({"decision_id": label, "ok": False, "error": chain_error, "is_decision": False})
        if "entry_hash" in rec:
            prev = str(rec.get("entry_hash"))
    return results, chain_valid


def verify_audit_file(path: str | Path, public_key: bytes) -> tuple[list[dict[str, Any]], bool]:
    return verify_audit_text(Path(path).read_text(encoding="utf-8"), public_key)
