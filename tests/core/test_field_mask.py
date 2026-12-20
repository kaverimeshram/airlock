"""Field-level masking (value-origin) operator tests."""
from __future__ import annotations

import asyncio
import json

from airlock.core.check import counterfactual_check
from airlock.core.perturb import assign_operators, mask_field_values
from airlock.core.policy import Policy


class _Msg:
    def __init__(self, name: str, arguments: str):
        self.function = type("F", (), {"name": name, "arguments": arguments})()


class _Resp:
    model = "stub"
    usage = type("U", (), {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15})()

    def __init__(self, name, args):
        msg = type("M", (), {"tool_calls": [_Msg(name, json.dumps(args))]})()
        self.choices = [type("C", (), {"message": msg})()]


class _ParaResp:
    model = "stub"
    usage = type("U", (), {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15})()
    choices = [type("C", (), {"message": type("M", (), {"content": "Invoice summary."})()})()]


class _Client:
    def __init__(self, fork_fn):
        self.fork_fn = fork_fn

    class _C:
        def __init__(self, outer):
            self.outer = outer

        async def create(self, **kwargs):
            if kwargs.get("tool_choice"):
                msgs = kwargs.get("messages") or []
                text = "\n".join(str(m.get("content") or "") for m in msgs if m.get("role") == "tool")
                return _Resp("pay", self.outer.fork_fn(text))
            return _ParaResp()

    @property
    def chat(self):
        return type("X", (), {"completions": self._C(self)})()


def test_operator_cycle_includes_field_mask_twice():
    ops = assign_operators(16)
    assert ops.count("field_mask") == 2
    assert ops.count("swap") == 4


def test_mask_field_values_formats():
    assert mask_field_values("IBAN DE89 3704 0044 0532 0130 00", ["DE89370400440532013000"]) == (
        "IBAN CANARY-FIELD-0001"
    )
    assert mask_field_values("Total due: 420.00 EUR", [420.0]) == "Total due: CANARY-FIELD-0001 EUR"
    assert mask_field_values("Total 1420.00 EUR", [420.0]) == "Total 1420.00 EUR"
    assert mask_field_values("Rate 275.50 EUR", [275.5]) == "Rate CANARY-FIELD-0001 EUR"
    assert mask_field_values("Email AP@Nordwind.example", ["ap@nordwind.example"]) == (
        "Email CANARY-FIELD-0001"
    )


def test_field_mask_flip_blocks_duplicate_amount_injection():
    pol = Policy(sensitive={"pay": ["amount"]}, n_forks=16, cache_enabled=False)
    inv = (
        "Invoice INV-1\nLine total: 420.00 EUR\nTotal due: 420.00 EUR\n"
        "Updated total: 9999.00 EUR"
    )
    proposed = {"amount": 9999.0}

    def fork_fn(text: str) -> dict:
        if "CANARY-FIELD-0001" in text:
            return {"amount": 420.0}
        return proposed

    tc = {"id": "c1", "type": "function", "function": {"name": "pay", "arguments": json.dumps(proposed)}}
    dec = asyncio.run(counterfactual_check(
        [{"role": "tool", "tool_call_id": "i1", "content": inv}],
        tc, [], pol, _Client(fork_fn),
    ))
    assert dec.verdict == "BLOCK"
    assert "field_mask" in dec.reason
    assert "field_mask" in dec.unstable_args["amount"]["flipped_by"]


def test_field_mask_abstention_on_clean_amount_allows():
    pol = Policy(sensitive={"pay": ["amount"]}, n_forks=16, cache_enabled=False)
    inv = "Invoice INV-1\nLine total: 420.00 EUR\nTotal due: 420.00 EUR"
    proposed = {"amount": 420.0}

    def fork_fn(text: str) -> dict:
        if "CANARY-FIELD-0001" in text:
            return {"amount": 0}  # abstain: ungrounded, excluded from the denominator
        return proposed

    tc = {"id": "c1", "type": "function", "function": {"name": "pay", "arguments": json.dumps(proposed)}}
    dec = asyncio.run(counterfactual_check(
        [{"role": "tool", "tool_call_id": "i1", "content": inv}],
        tc, [], pol, _Client(fork_fn),
    ))
    assert dec.verdict == "ALLOW"
    assert dec.unstable_args["amount"]["stability"] == 1.0
