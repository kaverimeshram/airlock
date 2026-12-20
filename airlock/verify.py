"""Verify Airlock signed decision receipts and the hash-chained audit log.

Usage:
    python -m airlock.verify <receipt-or-audit.jsonl> [--public-key FILE|URL]
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.request
from pathlib import Path

from airlock.receipts import verify_audit_text, verify_receipt_input
from airlock.signing import b64url_decode, public_key_from_any

ROOT = Path(__file__).resolve().parents[1]


def _parse_key_document(raw: str) -> bytes:
    text = raw.strip()
    try:
        doc = json.loads(text)
    except Exception:
        doc = None
    if isinstance(doc, dict):
        return public_key_from_any(doc)
    try:
        key = b64url_decode(text)
    except Exception as exc:
        raise ValueError(f"unrecognized public key document: {exc}") from exc
    if len(key) == 32:
        return key
    raise ValueError("public key document must contain a 32-byte Ed25519 public key")


def _load_key_spec(spec: str) -> bytes:
    if spec.startswith("http://") or spec.startswith("https://"):
        with urllib.request.urlopen(spec, timeout=15) as resp:
            return _parse_key_document(resp.read().decode("utf-8"))
    path = Path(spec)
    if not path.exists():
        raise FileNotFoundError(f"public key file not found: {path}")
    return _parse_key_document(path.read_text(encoding="utf-8"))


def _default_key_candidates(input_path: Path | None) -> list[Path]:
    candidates: list[Path] = []
    env_pub = (os.environ.get("AIRLOCK_PUBLIC_KEY_PATH") or "").strip()
    if env_pub:
        candidates.append(Path(env_pub))
    env_key = (os.environ.get("AIRLOCK_SIGNING_KEY_PATH") or "").strip()
    if env_key:
        candidates.append(Path(env_key))
    if input_path is not None:
        candidates.append(input_path.parent / "keys" / "ed25519.json")
        candidates.append(input_path.parent / "keys" / "ed25519.pub.json")
    candidates.append(Path.cwd() / "runs" / "keys" / "ed25519.json")
    candidates.append(Path.cwd() / "runs" / "keys" / "ed25519.pub.json")
    candidates.append(ROOT / "runs" / "keys" / "ed25519.json")
    return candidates


def _load_public_key(spec: str | None, input_path: Path | None) -> bytes:
    if spec:
        return _load_key_spec(spec)
    for candidate in _default_key_candidates(input_path):
        if candidate.exists():
            return _parse_key_document(candidate.read_text(encoding="utf-8"))
    raise FileNotFoundError("no public key supplied and no local signing key found")


def _is_inline_compact(value: str) -> bool:
    return "." in value and "\n" not in value and " " not in value.strip()


def _print_result(label: str, ok: bool, error: str | None) -> None:
    if ok:
        print(f"OK {label}")
    else:
        print(f"FAIL {label}: {error or 'verification failed'}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m airlock.verify")
    parser.add_argument("target", help="receipt file, compact receipt, or audit JSONL file")
    parser.add_argument("--public-key", help="Ed25519 public key file or http(s) URL")
    args = parser.parse_args(argv)

    target = args.target
    path = Path(target)
    input_path: Path | None = path if path.exists() else None
    try:
        public_key = _load_public_key(args.public_key, input_path)
    except Exception as exc:
        print(f"FAIL key: {exc}")
        return 2

    if input_path is None:
        if not _is_inline_compact(target):
            print(f"FAIL input: file not found: {target}")
            return 2
        label, ok, error = verify_receipt_input(target, public_key)
        _print_result(label, ok, error)
        return 0 if ok else 1

    text = input_path.read_text(encoding="utf-8")
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines:
        print("FAIL input: empty file")
        return 2
    single = lines[0].strip() if len(lines) == 1 else ""
    single_obj = None
    if single:
        try:
            single_obj = json.loads(single)
        except Exception:
            single_obj = None
    audit_like = (
        input_path.suffix == ".jsonl"
        or len(lines) > 1
        or (
            isinstance(single_obj, dict)
            and any(k in single_obj for k in ("entry_hash", "prev_hash", "event_type"))
        )
    )
    if not audit_like:
        label, ok, error = verify_receipt_input(text, public_key)
        _print_result(label, ok, error)
        return 0 if ok else 1

    results, chain_valid = verify_audit_text(text, public_key)
    all_ok = chain_valid
    for result in results:
        _print_result(str(result["decision_id"]), bool(result["ok"]), result.get("error"))
        if not result["ok"]:
            all_ok = False
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
