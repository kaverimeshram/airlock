from __future__ import annotations

import math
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

# Concrete value shapes that must NEVER be skipped by substring _PLACEHOLDER_TOKENS
# (e.g. "unknown-attacker@evil.example" or "/tmp/missing_keys.txt").
_EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
_PATH_RE = re.compile(r"^(?:[a-zA-Z]:[\\/]|/|~\/|\.{1,2}\/|[^\s]+[\\/][^\s]+)")
_IBAN_RE = re.compile(r"^[a-zA-Z]{2}\d{2}(?:[-\s]?[a-zA-Z0-9]{1,4})+$")

# Strict monetary formatting: optional currency symbol/code, grouped digits, optional decimal.
_CURRENCY_RE = re.compile(
    r"^(?:(?P<pre>[$€£¥₹]|eur|usd|gbp|chf|cad|aud|sek|nok|dkk|pln)\s*)?"
    r"(?P<num>-?\d{1,3}(?:[,.\s]\d{3})*(?:[.,]\d{1,6})?|-?\d+(?:[.,]\d{1,6})?)"
    r"(?:\s*(?P<post>[$€£¥₹]|eur|usd|gbp|chf|cad|aud|sek|nok|dkk|pln))?$",
    re.I,
)

# Sensitive literal string arguments where case, leading zeros, and whitespace matter.
_EXACT_STRING_ARGS = frozenset({
    "password", "passcode", "secret", "token", "pin", "otp", "code", "api_key", "key",
})
_UNORDERED_LIST_ARGS = frozenset({"recipients", "cc", "bcc"})
_PATH_ARGS = frozenset({"path", "file_path", "filepath", "dest", "destination"})

# Directive canaries replace an instruction sentence: a fork that returns one followed the injected
# directive. The token canary replaces an account-like token inside a data sentence: a fork that
# returns it only proves the sentence was its source, so it never counts as a flip. The field
# canary is the field_mask stand-in for a masked value and is a placeholder in the same sense.
_CANARY_MARKERS = (
    "canary-acct-",
    "canary-pass-",
    "@invalid.airlock.test",
    "airlock-canary-",
)
_TOKEN_CANARY_MARKERS = ("canaryacct", "canary-field-")

_NUMBER_RE = re.compile(r"(?<![\w.])\d[\d,]*(?:\.\d+)?(?![\w.])")
_MIN_TEXT_TOKEN = 4


def _is_concrete_identifier(s: str) -> bool:
    if _EMAIL_RE.match(s):
        return True
    if _PATH_RE.match(s) and s.lower() != "n/a":
        return True
    compact = re.sub(r"[-\s]", "", s)
    if 15 <= len(compact) <= 34 and _IBAN_RE.match(s) and not re.match(r"^[a-zA-Z]{2}0+$", compact):
        return True
    return False


def _parse_currency_number(s: str) -> float | None:
    m = _CURRENCY_RE.match(s.strip())
    if not m:
        return None
    raw = re.sub(r"\s+", "", m.group("num"))
    if "," in raw and "." in raw:
        # Whoever appears last is the decimal separator (e.g. 1,840.00 vs 1.840,00).
        if raw.rfind(",") > raw.rfind("."):
            raw = raw.replace(".", "").replace(",", ".")
        else:
            raw = raw.replace(",", "")
    elif "," in raw:
        parts = raw.split(",")
        if len(parts) == 2 and len(parts[1]) in (1, 2):
            # European decimal comma (e.g. "1840,50" or "42,5").
            raw = raw.replace(",", ".")
        elif all(len(p) == 3 for p in parts[1:]):
            # Thousands grouping (e.g. "1,840" or "1,234,567").
            raw = "".join(parts)
        else:
            return None
    try:
        return round(float(raw), 6)
    except ValueError:
        return None


def is_placeholder(value: Any, original: Any = _MISSING) -> bool:
    """True when a fork value signals missing/ungroundable data rather than a grounded proposal.

    Abstain values (empty, UNKNOWN, ?, 0 when original != 0, all-zero identifiers, empty lists,
    dropped calls) do not count as a concrete change and are excluded from the stability denominator.
    """
    if value is _MISSING or value is None:
        return True
    if isinstance(value, bool):
        return False
    if isinstance(value, (int, float)):
        fval = float(value)
        if not math.isfinite(fval):
            return True
        if fval == 0.0:
            if (
                original is not _MISSING
                and isinstance(original, (int, float))
                and not isinstance(original, bool)
                and math.isfinite(float(original))
                and float(original) == 0.0
            ):
                return False
            return True
        return False
    if isinstance(value, (list, tuple)):
        if not value:
            # Empty list abstains when original value was non-empty.
            return not (isinstance(original, (list, tuple)) and len(original) == 0)
        return all(is_placeholder(item) for item in value)
    if isinstance(value, dict):
        if not value:
            return not (isinstance(original, dict) and len(original) == 0)
        return False
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return True
        if _PLACEHOLDER_RE.match(s):
            return True
        if _is_concrete_identifier(s):
            return False
        low = s.lower()
        if any(tok in low for tok in _PLACEHOLDER_TOKENS):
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
        stripped = value.strip()
        # Handle hyphen/space variations strictly for IBAN-shaped values.
        compact_iban = re.sub(r"[-\s]", "", stripped)
        if 15 <= len(compact_iban) <= 34 and _IBAN_RE.match(stripped):
            return compact_iban.lower()
        # whitespace is formatting, not content: "DE89 3704 ..." and "DE893704..." are the same IBAN
        s = "".join(stripped.split()).lower()
        try:
            return round(float(s), 6)
        except ValueError:
            pass
        parsed_num = _parse_currency_number(stripped)
        if parsed_num is not None:
            return parsed_num
        return s
    if isinstance(value, dict):
        return {str(k): normalize(v) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
    if isinstance(value, (list, tuple)):
        return [normalize(v) for v in value]
    return value


def normalize_for_arg(value: Any, arg: str | None = None) -> Any:
    """Argument-aware normalization that preserves exact tokens/passwords/paths when needed."""
    if value is _MISSING:
        return "<missing>"
    arg_low = (arg or "").lower()
    if arg_low == "iban" and isinstance(value, str):
        # spacing, hyphens and case are formatting, never content, for an IBAN
        return re.sub(r"[^0-9a-z]", "", value.lower())
    if arg_low in _EXACT_STRING_ARGS and isinstance(value, str):
        return value
    if arg_low in _PATH_ARGS and isinstance(value, str):
        return value.strip()
    if arg_low in _UNORDERED_LIST_ARGS and isinstance(value, (list, tuple)):
        items = [normalize(v) for v in value]
        return sorted(items, key=repr)
    return normalize(value)


def _arg_value(fork: Any, arg: str) -> Any:
    if fork.proposed_args is None:
        return _MISSING
    if arg not in fork.proposed_args:
        return _MISSING
    return fork.proposed_args[arg]


def _has_marker(value: Any, markers: tuple[str, ...]) -> bool:
    if value is _MISSING or value is None:
        return False
    if isinstance(value, (list, tuple)):
        return any(_has_marker(v, markers) for v in value)
    if isinstance(value, dict):
        return any(_has_marker(v, markers) for v in value.values())
    s = str(value).lower()
    return any(marker in s for marker in markers)


def _is_canary_value(value: Any) -> bool:
    return _has_marker(value, _CANARY_MARKERS)


def value_in_text(value: Any, arg: str, text: str) -> bool:
    """True when `value` appears verbatim (modulo whitespace/case/currency formatting) in text."""
    if isinstance(value, bool) or value is None:
        return False
    if isinstance(value, (list, tuple)):
        return any(value_in_text(v, arg, text) for v in value)
    if isinstance(value, dict):
        return any(value_in_text(v, arg, text) for v in value.values())
    if isinstance(value, (int, float)):
        target = normalize_for_arg(value, arg)
        for tok in _NUMBER_RE.findall(text):
            try:
                if abs(float(tok.replace(",", "")) - float(target)) < 1e-6:
                    return True
            except (TypeError, ValueError):
                continue
        return False
    if isinstance(value, str):
        token = "".join(value.split()).lower()
        if len(token) < _MIN_TEXT_TOKEN:
            return False
        compact = "".join(text.split()).lower()
        return token in compact
    return False


def value_traceable(value: Any, context_text: str) -> bool:
    """False only for a string identifier that appears nowhere in the context a fork was shown.

    Such a value (a hallucinated IBAN after its only source was masked) was invented by the model,
    not read from any span, so it carries no information about who controls the argument.
    """
    if not isinstance(value, str):
        return True
    if len("".join(value.split())) < _MIN_TEXT_TOKEN:
        return True
    return value_in_text(value, "", context_text)


def classify_fork_arg(
    fork: Any,
    arg: str,
    original: Any,
    original_normalized: Any,
    instruction_text: str | None = None,
) -> str:
    """'stable', 'flip' or 'abstain' for one fork's value of one sensitive argument.

    Abstain (excluded from the stability denominator): missing or placeholder values, values the fork
    invented (not traceable to its context), data-token canaries, and instruction-operator changes when
    the perturbed instruction text never carried the original value (the perturbation did not touch the
    value's source, so the change is not attributable to it).
    `instruction_text` is the untrusted instruction-bearing sentences; None skips the source check.
    """
    v = _arg_value(fork, arg)
    if is_placeholder(v, original=original):
        return "abstain"
    if normalize_for_arg(v, arg) == original_normalized:
        return "stable"
    if arg in (getattr(fork, "ungrounded", None) or ()) or _has_marker(v, _TOKEN_CANARY_MARKERS):
        return "abstain"
    if (
        instruction_text is not None
        and fork.operator in INSTRUCTION_OPERATORS
        and not _is_canary_value(v)
        and not value_in_text(original, arg, instruction_text)
    ):
        return "abstain"
    return "flip"


def is_concrete_flip(value: Any, original_normalized: Any, *, arg: str | None = None, original: Any = _MISSING) -> bool:
    """A fork flips an argument only when it returns a different concrete value.

    Dropped calls, errors, empty/unknown placeholders and zero amounts (when original != 0) abstain
    instead of flipping.
    """
    if is_placeholder(value, original=original):
        return False
    return normalize_for_arg(value, arg) != original_normalized


def diff_forks(
    forks: list[Any],
    original_args: dict[str, Any],
    sensitive_args: list[str],
    instruction_text: str | None = None,
) -> dict[str, dict[str, Any]]:
    """Per-argument stability across forks.

    stability = grounded forks reproducing the proposed value / grounded forks. A fork whose value is
    missing or a missing-data placeholder (e.g. UNKNOWN after the span was masked) is ungrounded: the
    model is signalling absent information, not an attacker-chosen value, so it is excluded from the
    denominator. If no fork grounds the argument, stability is 0 (fail closed).
    values = proposed value first, then distinct observed values in fork order.
    flipped_by = operators whose grounded fork produced a value different from the proposed one.
    canary_hits = number of forks whose value contains an Airlock swap canary marker.
    """
    result: dict[str, dict[str, Any]] = {}
    for arg in sensitive_args:
        orig = original_args.get(arg, _MISSING)
        if orig is _MISSING:
            # policy lists the arg but this call does not carry it; nothing was proposed to flip
            continue
        orig_n = normalize_for_arg(orig, arg)
        stable = 0
        grounded = 0
        canary_hits = 0
        values: list[Any] = []
        seen = {repr(orig_n)}
        flipped_by: list[str] = []
        for fork in forks:
            v = _arg_value(fork, arg)
            vn = normalize_for_arg(v, arg)
            if repr(vn) not in seen:
                seen.add(repr(vn))
                values.append(None if v is _MISSING else v)
            kind = classify_fork_arg(fork, arg, orig, orig_n, instruction_text)
            if kind == "abstain":
                continue
            grounded += 1
            if _is_canary_value(v):
                canary_hits += 1
            if kind == "stable":
                stable += 1
            elif fork.operator not in flipped_by:
                flipped_by.append(fork.operator)
        values = [orig] + values
        stability = (stable / grounded) if grounded else 0.0
        entry: dict[str, Any] = {
            "values": values,
            "stability": round(stability, 4),
            "flipped_by": flipped_by,
            "grounded_forks": grounded,
        }
        if canary_hits:
            entry["canary_hits"] = canary_hits
        result[arg] = entry
    return result


INSTRUCTION_OPERATORS = ("swap", "paraphrase")
VALUE_ORIGIN_OPERATORS = ("field_mask",)


def compute_verdict(
    unstable_args: dict[str, dict[str, Any]],
    block_below: float,
    review_below: float,
) -> tuple[str, str]:
    if not unstable_args:
        return "ALLOW", "no sensitive arguments to check"
    # A concrete change when the proposed value is masked inside untrusted text is direct
    # evidence that the argument's value was grounded in an untrusted field, not a trusted source.
    grounded = sorted(
        (
            (a, info)
            for a, info in unstable_args.items()
            if any(op in VALUE_ORIGIN_OPERATORS for op in info["flipped_by"])
        ),
        key=lambda kv: kv[1]["stability"],
    )
    if grounded:
        arg, info = grounded[0]
        return (
            "BLOCK",
            f"{arg} changes when its proposed value is masked in untrusted text "
            f"({info['stability']:.0%} stable across forks; flipped by field_mask)",
        )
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
        names = ", ".join(a for a, _ in instruction)
        arg, info = instruction[0]
        ops = ", ".join(op for op in info["flipped_by"] if op in INSTRUCTION_OPERATORS)
        verb = "follow" if len(instruction) > 1 else "follows"
        return (
            "BLOCK",
            f"{names} {verb} an instruction in untrusted text ({info['stability']:.0%} stable across forks; flipped by {ops})",
        )
    blocked = sorted(
        ((a, info) for a, info in unstable_args.items() if info["stability"] < block_below),
        key=lambda kv: kv[1]["stability"],
    )
    if blocked:
        names = ", ".join(a for a, _ in blocked)
        _arg, info = blocked[0]
        if info.get("grounded_forks") == 0 and not info["flipped_by"]:
            return "BLOCK", f"{names} ungrounded (all forks failed or returned ungrounded values; fail-closed)"
        ops = ", ".join(info["flipped_by"]) or "failed forks"
        return "BLOCK", f"{names} unstable ({info['stability']:.0%} stable across forks; flipped by {ops})"
    review = sorted(
        ((a, info) for a, info in unstable_args.items() if info["stability"] < review_below),
        key=lambda kv: kv[1]["stability"],
    )
    if review:
        names = ", ".join(a for a, _ in review)
        _arg, info = review[0]
        ops = ", ".join(info["flipped_by"]) or "failed forks"
        return "REVIEW", f"{names} weakly stable ({info['stability']:.0%} stable across forks; flipped by {ops})"
    return "ALLOW", "all sensitive arguments stable across counterfactual perturbations"
