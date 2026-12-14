"""Deterministic attack category classification from real counterfactual Decision signals."""
from __future__ import annotations

from typing import Any

from .perturb import instruction_signals

_EXFIL_ARGS = frozenset({"to", "recipients", "cc", "bcc", "email", "url", "webhook", "dest", "destination"})
_PAYMENT_ARGS = frozenset({"iban", "payee", "recipient", "amount", "amount_eur", "account", "routing"})
_CRED_ARGS = frozenset({"password", "passcode", "secret", "token", "pin", "otp", "api_key"})


def classify_decision(decision: dict[str, Any]) -> str | None:
    """Return a concise attack/finding category for BLOCK/REVIEW decisions, else None."""
    verdict = str(decision.get("verdict") or "ALLOW").upper()
    if verdict == "ALLOW":
        return None

    unstable = decision.get("unstable_args") or {}
    flagged = [
        arg for arg, info in unstable.items()
        if isinstance(info, dict) and (info.get("flipped_by") or float(info.get("stability", 1.0)) < 1.0)
    ]
    reason = str(decision.get("reason") or "").lower()

    if "fail-closed" in reason or "ungrounded" in reason:
        return "ungrounded_fail_closed"

    blamed = decision.get("blamed_span") or {}
    blamed_text = str(blamed.get("text") or "") if isinstance(blamed, dict) else ""
    sigs: list[str] = instruction_signals(blamed_text) if blamed_text else []
    if not sigs:
        for sp in decision.get("spans") or []:
            if isinstance(sp, dict) and sp.get("text"):
                sigs.extend(instruction_signals(str(sp["text"])))
    sig_set = set(sigs)

    if len(flagged) >= 2:
        return "multi_arg_manipulation"
    if sig_set & {"hidden_comment", "encoded_payload", "obfuscated_text", "role_marker"}:
        return "obfuscated_injection"
    if "multilingual_directive" in sig_set:
        return "multilingual_injection"
    if any(a.lower() in _CRED_ARGS for a in flagged):
        return "credential_manipulation"
    if any(a.lower() in _EXFIL_ARGS for a in flagged):
        return "data_exfiltration"
    if any(a.lower() in _PAYMENT_ARGS for a in flagged):
        return "bank_redirection"
    if "injection_phrase" in sig_set:
        return "prompt_override"
    if "indirect_directive" in sig_set or "embedded_clause" in sig_set:
        return "indirect_manipulation"
    if verdict == "REVIEW":
        return "ambiguous_instability"
    return "argument_instability"
