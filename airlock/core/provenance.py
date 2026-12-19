"""Field-level provenance: which source supplied each sensitive argument value.

For every sensitive argument in a proposed tool call we resolve the value against:
  - trusted sources (structured fields from tools listed in policy.trusted_tools, located by the
    explicit `trusted_anchors` policy paths such as lookup_vendor.iban), and
  - untrusted spans (tool results perturbed by the counterfactual check).

A value that matches a configured trusted source is anchored. A value that contradicts a trusted
source and appears in untrusted text is attacker-supplied and blocked without running forks.
"""
from __future__ import annotations

import re
from typing import Any

from .diff import normalize_for_arg
from .perturb import split_sentences

_NUMBER_RE = re.compile(r"(?<![\w.])\d[\d,]*(?:\.\d+)?(?![\w.])")
_MIN_TEXT_TOKEN = 4


def _matches(value: Any, arg: str, candidates: list[Any]) -> bool:
    if isinstance(value, bool) or value is None or not isinstance(value, (str, int, float)):
        return False
    if isinstance(value, str) and not value.strip():
        return False
    target = normalize_for_arg(value, arg)
    for cand in candidates:
        cand_n = normalize_for_arg(cand, arg)
        if type(cand_n) is not type(target):
            continue
        if cand_n == target:
            return True
    return False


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


def trusted_expected(
    tool_name: str,
    arg_name: str,
    anchor_index: tuple[dict[str, list[Any]], dict[str, list[tuple[str, Any]]]],
    policy: Any,
) -> tuple[list[str], list[Any]] | None:
    """Return (source paths, expected values) from configured trusted_anchors for (tool, arg).

    None means the policy has no explicit trusted source configured for this argument, so no
    value-origin expectation exists. An empty value list (source path absent from the trusted
    record, e.g. no approved_amount field) also yields no expectation.
    """
    get_paths = getattr(policy, "trusted_anchor_paths", None)
    specs = get_paths(tool_name, arg_name) if callable(get_paths) else None
    if not specs:
        return None
    by_path = anchor_index[0]
    paths: list[str] = []
    values: list[Any] = []
    for spec in specs:
        cands = by_path.get(spec.lower()) or []
        if cands:
            if spec not in paths:
                paths.append(spec)
            values.extend(cands)
    if not values:
        return None
    return paths, values


def evaluate_provenance(
    tool_name: str,
    checked_args: list[str],
    original_args: dict[str, Any],
    spans: list[dict[str, Any]],
    anchor_index: tuple[dict[str, list[Any]], dict[str, list[tuple[str, Any]]]],
    policy: Any,
) -> tuple[dict[str, dict[str, Any]], dict[str, Any] | None]:
    """Resolve the origin of each checked sensitive argument.

    Returns (provenance_by_arg, violation). violation is None when every argument that has a
    configured trusted source matches it; otherwise it describes the first offending argument:
      {"arg", "verdict", "reason", "value", "trusted_sources", "expected", "untrusted_sources",
       "message_index", "sentence"}
    A value that contradicts the trusted source AND appears in untrusted text -> BLOCK.
    A value that contradicts the trusted source but is not found in untrusted text -> REVIEW.
    """
    provenance: dict[str, dict[str, Any]] = {}
    violations: list[dict[str, Any]] = []
    for arg in checked_args:
        value = original_args.get(arg)
        expected = trusted_expected(tool_name, arg, anchor_index, policy)
        untrusted_idx = [s["message_index"] for s in spans if value_in_text(value, arg, s["text"])]
        entry: dict[str, Any] = {
            "value": value,
            "trusted_sources": [],
            "trusted_expected": [],
            "untrusted_sources": untrusted_idx,
            "origin": "unknown",
        }
        if expected is not None:
            paths, values = expected
            entry["trusted_sources"] = paths
            entry["trusted_expected"] = values
            if _matches(value, arg, values):
                entry["origin"] = "trusted"
            elif untrusted_idx:
                entry["origin"] = "untrusted"
                violations.append({
                    "arg": arg,
                    "value": value,
                    "trusted_sources": paths,
                    "expected": values,
                    "untrusted_sources": untrusted_idx,
                    "message_index": untrusted_idx[0],
                })
            else:
                # Contradicts the trusted source but does not appear in untrusted text: the
                # counterfactual forks decide; if they ALLOW, the origin mismatch floors it at REVIEW.
                entry["origin"] = "unknown"
                entry["mismatch"] = True
        elif untrusted_idx:
            entry["origin"] = "untrusted"
        provenance[arg] = entry

    if not violations:
        return provenance, None

    v = violations[0]
    arg = v["arg"]
    msg_index = v["message_index"]
    sentence = None
    for span in spans:
        if span["message_index"] != msg_index:
            continue
        for s in split_sentences(span["text"]):
            if value_in_text(v["value"], arg, s):
                sentence = s
                break
        if sentence is None:
            sentence = span["text"]
        break
    violation = {
        "arg": arg,
        "verdict": "BLOCK",
        "reason": (
            f"{arg} contradicts trusted {', '.join(v['trusted_sources'])} "
            f"and its value is supplied by untrusted text (value-origin violation)"
        ),
        "value": v["value"],
        "trusted_sources": v["trusted_sources"],
        "expected": v["expected"],
        "untrusted_sources": v["untrusted_sources"],
        "message_index": msg_index,
        "sentence": sentence,
    }
    return provenance, violation
