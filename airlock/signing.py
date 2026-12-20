"""Ed25519 signing primitives (RFC 8032) with no third-party dependencies."""
from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path
from typing import Any

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
I = pow(2, (P - 1) // 4, P)


def _recover_x(y: int, sign: int) -> int | None:
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    if x2 == 0:
        return 0 if sign == 0 else None
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * I % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


_BY = 4 * pow(5, P - 2, P) % P
_BX = _recover_x(_BY, 0)
assert _BX is not None
B = (_BX, _BY, 1, _BX * _BY % P)
IDENTITY = (0, 1, 1, 0)


def _point_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = (y1 - x1) * (y2 - x2) % P
    b = (y1 + x1) * (y2 + x2) % P
    c = t1 * 2 * D * t2 % P
    d = z1 * 2 * z2 % P
    e = (b - a) % P
    f = (d - c) % P
    g = (d + c) % P
    h = (b + a) % P
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def _point_neg(pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x, y, z, t = pt
    return ((-x) % P, y, z, (-t) % P)


def _point_mul(scalar: int, pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    result = IDENTITY
    addend = pt
    while scalar > 0:
        if scalar & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        scalar >>= 1
    return result


def _point_encode(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _t = pt
    zinv = pow(z, P - 2, P)
    ax = x * zinv % P
    ay = y * zinv % P
    out = bytearray(ay.to_bytes(32, "little"))
    out[31] |= (ax & 1) << 7
    return bytes(out)


def _point_decode(data: bytes) -> tuple[int, int, int, int] | None:
    if len(data) != 32:
        return None
    raw = bytearray(data)
    sign = (raw[31] >> 7) & 1
    raw[31] &= 0x7F
    y = int.from_bytes(raw, "little")
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % P)


def _clamp(scalar_bytes: bytes) -> int:
    raw = bytearray(scalar_bytes)
    raw[0] &= 248
    raw[31] &= 127
    raw[31] |= 64
    return int.from_bytes(raw, "little")


def public_key_from_seed(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    digest = hashlib.sha512(seed).digest()
    scalar = _clamp(digest[:32])
    return _point_encode(_point_mul(scalar, B))


def sign(seed: bytes, message: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    digest = hashlib.sha512(seed).digest()
    scalar = _clamp(digest[:32])
    prefix = digest[32:]
    public = _point_encode(_point_mul(scalar, B))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % L
    r_encoded = _point_encode(_point_mul(r, B))
    k = int.from_bytes(hashlib.sha512(r_encoded + public + message).digest(), "little") % L
    s = (r + k * scalar) % L
    return r_encoded + s.to_bytes(32, "little")


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(public_key) != 32 or len(signature) != 64:
        return False
    a_point = _point_decode(public_key)
    r_point = _point_decode(signature[:32])
    if a_point is None or r_point is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= L:
        return False
    r_encoded = signature[:32]
    k = int.from_bytes(hashlib.sha512(r_encoded + public_key + message).digest(), "little") % L
    lhs = _point_mul(s, B)
    rhs = _point_add(r_point, _point_mul(k, a_point))
    return _point_encode(lhs) == _point_encode(rhs)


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
