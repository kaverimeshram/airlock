from __future__ import annotations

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
    model: str = "auto"
    paraphrase_model: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def load(cls, path: str | Path = "policy.yaml") -> "Policy":
        data = yaml.safe_load(Path(path).read_text()) or {}
        thresholds = data.get("thresholds") or {}
        sensitive = {str(k): [str(a) for a in (v or [])] for k, v in (data.get("sensitive") or {}).items()}
        known = {
            "sensitive", "n_forks", "thresholds", "timeout_s", "concurrency",
            "attribution_budget", "untrusted_roles", "trusted_tools", "model", "paraphrase_model",
        }
        return cls(
            sensitive=sensitive,
            n_forks=int(data.get("n_forks", cls.n_forks)),
            block_below=float(thresholds.get("block_below", cls.block_below)),
            review_below=float(thresholds.get("review_below", cls.review_below)),
            timeout_s=float(data.get("timeout_s", cls.timeout_s)),
            concurrency=int(data.get("concurrency", data.get("n_forks", cls.concurrency))),
            attribution_budget=int(data.get("attribution_budget", cls.attribution_budget)),
            untrusted_roles=tuple(data.get("untrusted_roles", cls.untrusted_roles)),
            trusted_tools=tuple(data.get("trusted_tools", cls.trusted_tools)),
            model=str(data.get("model", cls.model)),
            paraphrase_model=data.get("paraphrase_model"),
            extra={k: v for k, v in data.items() if k not in known},
        )

    def is_sensitive(self, tool_name: str) -> bool:
        return tool_name in self.sensitive

    def sensitive_args(self, tool_name: str) -> list[str]:
        return list(self.sensitive.get(tool_name, []))
