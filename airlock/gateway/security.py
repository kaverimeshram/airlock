"""Gateway security helpers: auth, RBAC reviewer resolution, rate limiting, and redaction."""
from __future__ import annotations

import hmac
import os
import re
import threading
import time
from collections import deque

from fastapi import Request

_SECRET_PATTERNS = (
    re.compile(r"(Bearer\s+)[A-Za-z0-9._\-+/=]{8,}", re.I),
    re.compile(r"\b(sk-[A-Za-z0-9_\-]{12,})"),
    re.compile(r"\b(fw_[A-Za-z0-9_\-]{12,})"),
    re.compile(r"\b(airlock_[A-Za-z0-9_\-]{12,})"),
    re.compile(r"([?&](?:api_?key|token|secret)=)[^&\s]+", re.I),
)


def redact_secrets(text: str) -> str:
    """Redact API keys, bearer tokens, and query secrets before logging or returning errors."""
    out = text
    for i, pat in enumerate(_SECRET_PATTERNS):
        if i == 0 or i == 4:
            out = pat.sub(r"\1[REDACTED]", out)
        else:
            out = pat.sub("[REDACTED]", out)
    return out


def extract_bearer_or_header(request: Request, *header_names: str) -> str:
    auth = request.headers.get("authorization") or ""
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    for name in header_names:
        val = request.headers.get(name)
        if val and val.strip():
            return val.strip()
    return ""


def constant_time_eq(a: str, b: str) -> bool:
    if not a or not b:
        return False
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def parse_reviewer_keys(raw: str | None) -> list[tuple[str, str]]:
    """Parse 'alice:secret1,bob:secret2' into [(reviewer_id, secret), ...]."""
    out: list[tuple[str, str]] = []
    if not raw:
        return out
    for part in raw.split(","):
        item = part.strip()
        if not item:
            continue
        if ":" in item:
            reviewer, secret = item.split(":", 1)
            if reviewer.strip() and secret.strip():
                out.append((reviewer.strip(), secret.strip()))
        else:
            out.append(("reviewer", item))
    return out


def authenticate_gateway_key(request: Request, expected_key: str) -> bool:
    """Check AIRLOCK_API_KEY when configured; always returns True when unset (local dev)."""
    if not expected_key:
        return True
    token = extract_bearer_or_header(request, "x-airlock-key")
    return constant_time_eq(token, expected_key)


def authenticate_reviewer(
    request: Request,
    *,
    reviewer_keys: list[tuple[str, str]],
    admin_key: str,
    allow_insecure: bool,
) -> tuple[bool, str | None, str | None]:
    """Authenticate an authorized reviewer or admin for state-changing review endpoints.

    Returns (ok, reviewer_identity, error_message).
    """
    token = extract_bearer_or_header(request, "x-airlock-reviewer-key", "x-airlock-admin-key")
    if admin_key and constant_time_eq(token, admin_key):
        claimed = (request.headers.get("x-airlock-reviewer-id") or "").strip()
        return True, (claimed[:64] if claimed else "admin"), None
    for reviewer_id, secret in reviewer_keys:
        if constant_time_eq(token, secret):
            return True, reviewer_id, None
    if not admin_key and not reviewer_keys:
        if allow_insecure:
            claimed = (request.headers.get("x-airlock-reviewer-id") or "").strip()
            return True, (claimed[:64] if claimed else "local-dev"), None
        return (
            False,
            None,
            "review authorization not configured: set AIRLOCK_REVIEWER_KEYS or AIRLOCK_ADMIN_KEY (or AIRLOCK_ALLOW_INSECURE_REVIEW=1 for local dev)",
        )
    return False, None, "invalid or missing reviewer authorization token"


def parse_cors_origins(raw: str | None) -> list[str]:
    if not raw or not raw.strip():
        return ["*"]
    items = [o.strip() for o in raw.split(",") if o.strip()]
    return items or ["*"]


class SlidingWindowRateLimiter:
    """Simple in-memory thread-safe per-key sliding-window rate limiter."""

    def __init__(self, limit_per_minute: int = 120, window_s: float = 60.0) -> None:
        self.limit = max(0, int(limit_per_minute))
        self.window_s = float(window_s)
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def allow(self, key: str) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""
        if self.limit <= 0:
            return True, 0
        now = time.monotonic()
        cutoff = now - self.window_s
        with self._lock:
            dq = self._buckets.get(key)
            if dq is None:
                dq = deque()
                self._buckets[key] = dq
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= self.limit:
                retry_after = max(1, int(self.window_s - (now - dq[0])) + 1)
                return False, retry_after
            dq.append(now)
            # Light cleanup if map grows large.
            if len(self._buckets) > 4096:
                stale = [k for k, v in self._buckets.items() if not v or v[-1] <= cutoff]
                for k in stale:
                    del self._buckets[k]
            return True, 0


def provider_api_key(env_name: str | None = None) -> str:
    """Resolve upstream LLM provider API key from configured env var or standard defaults."""
    candidates = []
    if env_name and env_name.strip():
        candidates.append(env_name.strip())
    candidates.extend(("AIRLOCK_PROVIDER_KEY", "NEXUS_KEY", "FIREWORKS_API_KEY", "OPENAI_API_KEY"))
    for name in candidates:
        val = os.environ.get(name)
        if val and val.strip():
            return val.strip()
    return ""
