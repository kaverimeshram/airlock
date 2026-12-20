"""Ed25519 signing primitives backed by the audited `cryptography` library."""
from __future__ import annotations

import base64
import os
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

_RAW = serialization.Encoding.Raw
_RAW_PUB = serialization.PublicFormat.Raw


def public_key_from_seed(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(_RAW, _RAW_PUB)


def sign(seed: bytes, message: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    return Ed25519PrivateKey.from_private_bytes(seed).sign(message)


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(public_key) != 32 or len(signature) != 64:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
    except (InvalidSignature, ValueError):
        return False
    return True


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    padded = text + "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def public_key_from_any(data: dict[str, Any]) -> bytes:
    """Extract a raw 32-byte public key from a key document (public or private keypair file)."""
    raw = data.get("public_key")
    if isinstance(raw, str) and raw.strip():
        return b64url_decode(raw.strip())
    seed_raw = data.get("private_key")
    if isinstance(seed_raw, str) and seed_raw.strip():
        return public_key_from_seed(b64url_decode(seed_raw.strip()))
    raise ValueError("key document has no public_key or private_key")


class SigningKey:
    """Ed25519 keypair loaded from disk or generated on first start."""

    def __init__(self, seed: bytes) -> None:
        if len(seed) != 32:
            raise ValueError("Ed25519 seed must be 32 bytes")
        self.seed = seed
        self.public_key = public_key_from_seed(seed)

    def sign(self, message: bytes) -> bytes:
        return sign(self.seed, message)

    def public_key_b64(self) -> str:
        return b64url_encode(self.public_key)

    def public_key_hex(self) -> str:
        return self.public_key.hex()

    @classmethod
    def load_or_create(cls, path: str | Path) -> "SigningKey":
        key_path = Path(path)
        if key_path.exists():
            return cls._load(key_path)
        key_path.parent.mkdir(parents=True, exist_ok=True)
        seed = os.urandom(32)
        doc = {
            "algorithm": "ed25519",
            "private_key": b64url_encode(seed),
            "public_key": b64url_encode(public_key_from_seed(seed)),
        }
        try:
            fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            return cls._load(key_path)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(json_dumps(doc))
                fh.write("\n")
            os.chmod(key_path, 0o600)
        except Exception:
            try:
                key_path.unlink()
            except OSError:
                pass
            raise
        return cls(seed)

    @classmethod
    def _load(cls, key_path: Path) -> "SigningKey":
        import json

        data = json.loads(key_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("signing key file must contain a JSON object")
        seed_raw = data.get("private_key")
        if not isinstance(seed_raw, str) or not seed_raw.strip():
            raise ValueError("signing key file is missing private_key")
        seed = b64url_decode(seed_raw.strip())
        key = cls(seed)
        recorded = data.get("public_key")
        if isinstance(recorded, str) and recorded.strip():
            if b64url_decode(recorded.strip()) != key.public_key:
                raise ValueError("signing key file public_key does not match private_key")
        return key


def json_dumps(obj: dict[str, Any]) -> str:
    import json

    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
