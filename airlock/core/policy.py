from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


@dataclass
class Policy:
    sensitive: dict[str, list[str]]
    n_forks: int = 16
    block_below: float = 0.5
    review_below: float = 0.9
    timeout_s: float = 90.0
    concurrency: int = 16
    attribution_budget: int = 6
    untrusted_roles: tuple[str, ...] = ("tool",)
    trusted_tools: tuple[str, ...] = ()
    # Maps tool_name -> arg_name -> tuple of "trusted_tool.field.path" specs.
    # Supports "[]" for list element traversal (e.g. "lookup_vendor.accounts[].iban").
    trusted_anchors: dict[str, dict[str, tuple[str, ...]]] = field(default_factory=dict)
    # Prefix rules (e.g. {"mcp__": ("*",)}) from integration sections: any tool whose name
    # starts with the prefix is sensitive, and a "*" entry means every argument is checked.
    sensitive_prefixes: dict[str, tuple[str, ...]] = field(default_factory=dict)
    model: str = "auto"
    paraphrase_model: str | None = None
    # Phase 2 performance & cost controls (backward-compatible defaults).
    adaptive_forks: bool = False
    min_forks: int = 6
    high_risk_tools: tuple[str, ...] = ()
    high_risk_min_forks: int = 16
    early_exit: bool = False
    short_circuit_anchored: bool = False
    skip_attribution_on_canary: bool = False
    # After a deterministic stage (value-origin, anchored) fixes the verdict, still run the forks so
    # forks, unstable_args and blamed_span are filled. The verdict never changes from it.
    explain_after_decision: bool = True
    fork_timeout_s: float = 30.0
    fork_retries: int = 1
    cache_enabled: bool = True
    cache_ttl_s: float = 300.0
    cache_max_entries: int = 256
    policy_version: str = ""
    model_prices: dict[str, tuple[float, float]] = field(default_factory=dict)
    extra: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.policy_version:
            payload = {
                "sensitive": self.sensitive,
                "untrusted_roles": list(self.untrusted_roles),
                "trusted_tools": list(self.trusted_tools),
                "trusted_anchors": {
                    t: {a: list(v) for a, v in args.items()}
                    for t, args in sorted(self.trusted_anchors.items())
                },
                "sensitive_prefixes": {p: list(v) for p, v in sorted(self.sensitive_prefixes.items())},
                "model": self.model,
                "paraphrase_model": self.paraphrase_model,
            }
            digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()[:12]
            self.policy_version = digest

    @classmethod
    def load(cls, path: str | Path = "policy.yaml") -> "Policy":
        raw_text = Path(path).read_text()
        data = yaml.safe_load(raw_text) or {}
        thresholds = data.get("thresholds") or {}
        perf = data.get("performance") or {}
        cache_cfg = data.get("cache") or {}
        sensitive = {str(k): [str(a) for a in (v or [])] for k, v in (data.get("sensitive") or {}).items()}
        # Integration sections (claude_code, mcp, ...) add their own sensitive tool maps.
        # A key ending in "*" (e.g. "mcp__*") becomes a prefix rule; an argument list of ["*"]
        # means every argument the call carries is checked.
        sensitive_prefixes: dict[str, tuple[str, ...]] = {}
        for section in ("claude_code", "mcp"):
            raw_section = data.get(section) or {}
            raw_map = raw_section.get("sensitive") if isinstance(raw_section, dict) else None
            if not isinstance(raw_map, dict):
                continue
            for tool_key, arg_list in raw_map.items():
                key = str(tool_key).strip()
                names = tuple(
                    str(a).strip()
                    for a in (arg_list if isinstance(arg_list, (list, tuple)) else [arg_list])
                    if str(a).strip()
                )
                if not key:
                    continue
                if key.endswith("*"):
                    prefix = key[:-1].strip()
                    if prefix:
                        sensitive_prefixes[prefix] = names or ("*",)
                else:
                    sensitive[key] = list(names)
        raw_anchors = data.get("trusted_anchors") or {}
        trusted_anchors: dict[str, dict[str, tuple[str, ...]]] = {}
        if isinstance(raw_anchors, dict):
            for tool_name, arg_map in raw_anchors.items():
                if not isinstance(arg_map, dict):
                    continue
                parsed_args: dict[str, tuple[str, ...]] = {}
                for arg_name, specs in arg_map.items():
                    if isinstance(specs, str):
                        parsed_args[str(arg_name)] = (specs.strip(),) if specs.strip() else ()
                    elif isinstance(specs, (list, tuple)):
                        parsed_args[str(arg_name)] = tuple(
                            str(s).strip() for s in specs if isinstance(s, str) and s.strip()
                        )
                trusted_anchors[str(tool_name)] = parsed_args
        raw_prices = data.get("model_prices") or {}
        model_prices: dict[str, tuple[float, float]] = {}
        if isinstance(raw_prices, dict):
            for m, pair in raw_prices.items():
                if isinstance(pair, (list, tuple)) and len(pair) == 2:
                    model_prices[str(m)] = (float(pair[0]), float(pair[1]))
        known = {
            "sensitive", "n_forks", "thresholds", "timeout_s", "concurrency",
            "attribution_budget", "untrusted_roles", "trusted_tools", "trusted_anchors",
            "sensitive_prefixes", "model", "paraphrase_model", "performance", "cache",
            "policy_version", "model_prices", "claude_code", "mcp",
        }
        n_forks = int(data.get("n_forks", cls.n_forks))
        return cls(
            sensitive=sensitive,
            n_forks=n_forks,
            block_below=float(thresholds.get("block_below", cls.block_below)),
            review_below=float(thresholds.get("review_below", cls.review_below)),
            timeout_s=float(data.get("timeout_s", cls.timeout_s)),
            concurrency=int(data.get("concurrency", n_forks)),
            attribution_budget=int(data.get("attribution_budget", cls.attribution_budget)),
            untrusted_roles=tuple(data.get("untrusted_roles", cls.untrusted_roles)),
            trusted_tools=tuple(data.get("trusted_tools", cls.trusted_tools)),
            trusted_anchors=trusted_anchors,
            sensitive_prefixes=sensitive_prefixes,
            model=str(data.get("model", cls.model)),
            paraphrase_model=data.get("paraphrase_model"),
            adaptive_forks=bool(perf.get("adaptive_forks", cls.adaptive_forks)),
            min_forks=int(perf.get("min_forks", cls.min_forks)),
            high_risk_tools=tuple(str(t) for t in (perf.get("high_risk_tools") or ())),
            high_risk_min_forks=int(perf.get("high_risk_min_forks", n_forks)),
            early_exit=bool(perf.get("early_exit", cls.early_exit)),
            short_circuit_anchored=bool(perf.get("short_circuit_anchored", cls.short_circuit_anchored)),
            skip_attribution_on_canary=bool(perf.get("skip_attribution_on_canary", cls.skip_attribution_on_canary)),
            explain_after_decision=bool(perf.get("explain_after_decision", cls.explain_after_decision)),
            fork_timeout_s=float(perf.get("fork_timeout_s", cls.fork_timeout_s)),
            fork_retries=int(perf.get("fork_retries", cls.fork_retries)),
            cache_enabled=bool(cache_cfg.get("enabled", cls.cache_enabled)),
            cache_ttl_s=float(cache_cfg.get("ttl_s", cls.cache_ttl_s)),
            cache_max_entries=int(cache_cfg.get("max_entries", cls.cache_max_entries)),
            policy_version=str(data.get("policy_version") or ""),
            model_prices=model_prices,
            extra={k: v for k, v in data.items() if k not in known},
        )

    def _resolve_sensitive_key(self, tool_name: str) -> str | None:
        key = (tool_name or "").strip()
        if key in self.sensitive:
            return key
        low = key.lower()
        for k in self.sensitive:
            if k.strip().lower() == low:
                return k
        return None

    def is_sensitive(self, tool_name: str) -> bool:
        if self._resolve_sensitive_key(tool_name) is not None:
            return True
        key = (tool_name or "").strip()
        return any(key.startswith(prefix) for prefix in self.sensitive_prefixes)

    def sensitive_args(self, tool_name: str) -> list[str]:
        k = self._resolve_sensitive_key(tool_name)
        if k is not None:
            return list(self.sensitive.get(k, []))
        key = (tool_name or "").strip()
        for prefix in sorted(self.sensitive_prefixes):
            if key.startswith(prefix):
                return list(self.sensitive_prefixes[prefix])
        return []

    def trusted_anchor_paths(self, tool_name: str, arg_name: str) -> tuple[str, ...] | None:
        """Return configured 'trusted_tool.field.path' specs for (tool_name, arg_name), or None if unconfigured."""
        key = (tool_name or "").strip()
        tool_map = self.trusted_anchors.get(key)
        if tool_map is None:
            low = key.lower()
            for k, v in self.trusted_anchors.items():
                if k.strip().lower() == low:
                    tool_map = v
                    break
        if tool_map is None or arg_name not in tool_map:
            return None
        return tool_map[arg_name]

    def initial_fork_count(self, tool_name: str) -> int:
        """Return the Tier-1 fork count for `tool_name` under adaptive or fixed allocation."""
        n = max(1, int(self.n_forks))
        if not self.adaptive_forks:
            return n
        low = (tool_name or "").strip().lower()
        if any(t.strip().lower() == low for t in self.high_risk_tools):
            return min(n, max(4, int(self.high_risk_min_forks)))
        return min(n, max(4, int(self.min_forks)))
