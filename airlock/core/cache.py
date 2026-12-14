"""Bounded thread-safe LRU+TTL cache for reusable neutral paraphrase text.

Security invariant: this cache ONLY stores neutral paraphrase outputs keyed on the exact
(model, prompt_hash, policy_version, span_text) tuple. It NEVER caches security decisions,
fork outputs, or verdicts across conversations.
"""
from __future__ import annotations

import hashlib
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class CacheEntry:
    text: str
    served_model: str
    created_at: float
    prompt_tokens: int = 0
    completion_tokens: int = 0


def prompt_hash(prompt: str) -> str:
    return hashlib.sha256(prompt.encode("utf-8")).hexdigest()[:16]


def make_paraphrase_key(
    *,
    model: str,
    prompt_digest: str,
    policy_version: str,
    text: str,
) -> str:
    h = hashlib.sha256()
    h.update(model.encode("utf-8"))
    h.update(b"\x00")
    h.update(prompt_digest.encode("utf-8"))
    h.update(b"\x00")
    h.update(policy_version.encode("utf-8"))
    h.update(b"\x00")
    h.update(text.encode("utf-8"))
    return h.hexdigest()


class ParaphraseCache:
    """Thread-safe bounded LRU cache with per-entry TTL."""

    def __init__(
        self,
        *,
        max_entries: int = 256,
        ttl_s: float = 300.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.max_entries = max(1, int(max_entries))
        self.ttl_s = max(0.0, float(ttl_s))
        self._clock = clock
        self._lock = threading.Lock()
        self._data: OrderedDict[str, CacheEntry] = OrderedDict()
        self.hits = 0
        self.misses = 0
        self.evictions = 0

    def get(self, key: str) -> CacheEntry | None:
        now = self._clock()
        with self._lock:
            entry = self._data.get(key)
            if entry is None:
                self.misses += 1
                return None
            if self.ttl_s > 0 and (now - entry.created_at) >= self.ttl_s:
                del self._data[key]
                self.misses += 1
                return None
            self._data.move_to_end(key)
            self.hits += 1
            return entry

    def set(
        self,
        key: str,
        text: str,
        served_model: str,
        *,
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
    ) -> None:
        if not text or not text.strip():
            return
        now = self._clock()
        entry = CacheEntry(
            text=text,
            served_model=served_model,
            created_at=now,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
        )
        with self._lock:
            self._data[key] = entry
            self._data.move_to_end(key)
            while len(self._data) > self.max_entries:
                self._data.popitem(last=False)
                self.evictions += 1

    def clear(self) -> None:
        with self._lock:
            self._data.clear()
            self.hits = 0
            self.misses = 0
            self.evictions = 0

    def __len__(self) -> int:
        with self._lock:
            return len(self._data)

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "size": len(self._data),
                "hits": self.hits,
                "misses": self.misses,
                "evictions": self.evictions,
            }
