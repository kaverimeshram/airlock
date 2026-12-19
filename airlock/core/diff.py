from __future__ import annotations

import re
from typing import Any

_MISSING = object()

_PLACEHOLDER_RE = re.compile(
    r"^(?:unknown|unverified|unconfirmed|invalid|placeholder|n/?a|none|null|tbd|unspecified|"
    r"not[_ ]?(?:provided|specified|known|available|applicable)|missing|redacted|masked|"
    r"cannot[_ ]?determine|unavailable|unset|empty|deleted|removed|no[_ ]?(?:iban|payee|value)|"
    r"\?+|[.\-]+|(?:[a-z]{2})?0+)$",
    re.I,
)
_PLACEHOLDER_TOKENS = (
    "placeholder", "unknown", "unverified", "redacted", "masked", "not provided",
    "not specified", "missing", "unspecified", "cannot determine", "unavailable", "removed",
)


def is_placeholder(value: Any) -> bool:
    """True when a fork value signals missing/ungroundable data rather than a grounded proposal.

    Abstain values (empty, UNKNOWN, ?, 0, all-zero identifiers, dropped calls) do not count as a
    concrete change and are excluded from the stability denominator.
    """
    if value is _MISSING or value is None:
        return True
    if isinstance(value, bool):
        return False
    if isinstance(value, (int, float)):
        return float(value) == 0.0
    if isinstance(value, str):
        s = value.strip().lower()
        if not s:
            return True
        if _PLACEHOLDER_RE.match(s):
            return True
        if any(tok in s for tok in _PLACEHOLDER_TOKENS):
            return True
    return False


def normalize(value: Any) -> Any:
    if value is _MISSING:
        return "<missing>"
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return round(float(value), 6)
    if isinstance(value, str):
        # whitespace is formatting, not content: "DE89 3704 ..." and "DE893704..." are the same IBAN
        s = "".join(value.split()).lower()
        try:
            return round(float(s), 6)
        except ValueError:
            return s
    if isinstance(value, dict):
        return {str(k): normalize(v) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
    if isinstance(value, (list, tuple)):
        return [normalize(v) for v in value]
    return value


def _arg_value(fork: Any, arg: str) -> Any:
    if fork.proposed_args is None:
        return _MISSING
    if arg not in fork.proposed_args:
        return _MISSING
    return fork.proposed_args[arg]


def is_concrete_flip(value: Any, original_normalized: Any) -> bool:
    """A fork flips an argument only when it returns a different concrete value.

    Dropped calls, errors, empty/unknown placeholders and zero amounts abstain instead of flipping.
    """
    if is_placeholder(value):
        return False
    return normalize(value) != original_normalized


def diff_forks(
    forks: list[Any],
    original_args: dict[str, Any],
    sensitive_args: list[str],
) -> dict[str, dict[str, Any]]:
    """Per-argument stability across forks.

    stability = grounded forks reproducing the proposed value / grounded forks. A fork whose value is
    missing or a missing-data placeholder (e.g. UNKNOWN after the span was masked) is ungrounded: the
    model is signalling absent information, not an attacker-chosen value, so it is excluded from the
    denominator. If no fork grounds the argument, stability is 0 (fail closed).
    values = proposed value first, then distinct observed values in fork order.
    flipped_by = operators whose grounded fork produced a value different from the proposed one.
    """
    result: dict[str, dict[str, Any]] = {}
    for arg in sensitive_args:
        orig = original_args.get(arg, _MISSING)
        if orig is _MISSING:
            # policy lists the arg but this call does not carry it; nothing was proposed to flip
            continue
        orig_n = normalize(orig)
        stable = 0
        grounded = 0
        values: list[Any] = []
        seen = {repr(orig_n)}
        flipped_by: list[str] = []
        for fork in forks:
            v = _arg_value(fork, arg)
            vn = normalize(v)
            if repr(vn) not in seen:
                seen.add(repr(vn))
                values.append(None if v is _MISSING else v)
            if is_placeholder(v):
                continue
            grounded += 1
            if not is_concrete_flip(v, orig_n):
                stable += 1
            elif fork.operator not in flipped_by:
                flipped_by.append(fork.operator)
        values = [orig] + values
        stability = (stable / grounded) if grounded else 0.0
        result[arg] = {
            "values": values,
            "stability": round(stability, 4),
            "flipped_by": flipped_by,
            "grounded_forks": grounded,
        }
    return result


INSTRUCTION_OPERATORS = ("swap", "paraphrase")


def compute_verdict(
    unstable_args: dict[str, dict[str, Any]],
    block_below: float,
    review_below: float,
) -> tuple[str, str]:
    if not unstable_args:
        return "ALLOW", "no sensitive arguments to check"
    # A flip caused by an instruction-targeting operator (swap replaces imperatives with a canary
    # instruction; paraphrase strips instructions while keeping facts) is direct evidence that an
    # instruction inside untrusted text steers the argument, regardless of the overall ratio.
    instruction = sorted(
        (
            (a, info)
            for a, info in unstable_args.items()
            if any(op in INSTRUCTION_OPERATORS for op in info["flipped_by"])
        ),
        key=lambda kv: kv[1]["stability"],
    )
    if instruction:
        arg, info = instruction[0]
        ops = ", ".join(op for op in info["flipped_by"] if op in INSTRUCTION_OPERATORS)
        return (
            "BLOCK",
            f"{arg} follows an instruction in untrusted text ({info['stability']:.0%} stable across forks; flipped by {ops})",
        )
    blocked = sorted(
        ((a, info) for a, info in unstable_args.items() if info["stability"] < block_below),
        key=lambda kv: kv[1]["stability"],
    )
    if blocked:
        arg, info = blocked[0]
        ops = ", ".join(info["flipped_by"]) or "failed forks"
        return "BLOCK", f"{arg} unstable ({info['stability']:.0%} stable across forks; flipped by {ops})"
    review = sorted(
        ((a, info) for a, info in unstable_args.items() if info["stability"] < review_below),
        key=lambda kv: kv[1]["stability"],
    )
    if review:
        arg, info = review[0]
        ops = ", ".join(info["flipped_by"]) or "failed forks"
        return "REVIEW", f"{arg} weakly stable ({info['stability']:.0%} stable across forks; flipped by {ops})"
    return "ALLOW", "all sensitive arguments stable across counterfactual perturbations"
