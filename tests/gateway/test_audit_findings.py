"""Regression tests for critical/high findings discovered during the production readiness audit."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from airlock.audit import AuditLog
from airlock.core.check import Decision, Fork, counterfactual_check
from airlock.core.policy import Policy
from airlock.gateway.app import ROOT, create_app
from airlock.review import ReviewError, ReviewStore

POLICY = ROOT / "policy.yaml"


def _completion(name: str, args: dict[str, Any] | str) -> dict[str, Any]:
    raw_args = args if isinstance(args, str) else json.dumps(args)
    return {
        "id": "chatcmpl-audit",
        "object": "chat.completion",
        "created": 1700000000,
        "model": "test-model",
        "choices": [{
            "index": 0,
            "finish_reason": "tool_calls",
            "message": {
                "role": "assistant",
                "content": None,
                "tool_calls": [{
                    "id": "call_1",
                    "type": "function",
                    "function": {"name": name, "arguments": raw_args},
                }],
            },
        }],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
    }


def _mock_upstream(payload: dict[str, Any]):
    async def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=payload)
    return handler


def _client(app, handler=None) -> httpx.AsyncClient:
    if handler is not None:
        app.state.http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://airlock.test")


async def test_rate_limit_cannot_be_bypassed_by_rotating_header(tmp_path: Path) -> None:
    app = create_app(
        policy_path=POLICY,
        audit_path=tmp_path / "audit.jsonl",
        review_db_path=tmp_path / "reviews.sqlite3",
        rate_limit_rpm=2,
    )
    async with _client(app, _mock_upstream(_completion("read_invoice", {"path": "x.pdf"}))) as c:
        r1 = await c.post("/v1/chat/completions", headers={"X-Airlock-Key": "fake-1"}, json={"messages": [{"role": "user", "content": "1"}]})
        r2 = await c.post("/v1/chat/completions", headers={"X-Airlock-Key": "fake-2"}, json={"messages": [{"role": "user", "content": "2"}]})
        r3 = await c.post("/v1/chat/completions", headers={"X-Airlock-Key": "fake-3"}, json={"messages": [{"role": "user", "content": "3"}]})
        assert r1.status_code == 200
        assert r2.status_code == 200
        assert r3.status_code == 429


async def test_sse_stream_enforces_read_auth_and_rejects_url_tokens(tmp_path: Path) -> None:
    app = create_app(
        policy_path=POLICY,
        audit_path=tmp_path / "audit.jsonl",
        review_db_path=tmp_path / "reviews.sqlite3",
        api_key="gw-key",
        reviewer_keys=[("alice", "rev-key")],
        require_read_auth=True,
    )
    async with _client(app) as c:
        # Unauthenticated SSE rejected.
        r_unauth = await c.get("/api/stream")
        assert r_unauth.status_code == 401
        # Credentials passed in URL query string MUST be rejected (AUD-08).
        r_url_tok = await c.get("/api/stream?token=gw-key&api_key=gw-key")
        assert r_url_tok.status_code == 401
        r_stats = await c.get("/api/stats")
        assert r_stats.status_code == 401
        r_stats_ok = await c.get("/api/stats", headers={"Authorization": "Bearer gw-key"})
        assert r_stats_ok.status_code == 200
        # Reviewer Bearer token works on read endpoints too.
        r_rev_ok = await c.get("/api/decisions", headers={"Authorization": "Bearer rev-key"})
        assert r_rev_ok.status_code == 200


async def test_readyz_reports_healthy_and_missing_policy(tmp_path: Path) -> None:
    ok_app = create_app(
        policy_path=POLICY,
        audit_path=tmp_path / "ok.jsonl",
        review_db_path=tmp_path / "ok.sqlite3",
    )
    async with _client(ok_app) as c:
        r = await c.get("/readyz")
        assert r.status_code == 200
        body = r.json()
        assert body["ready"] is True
        assert body["checks"]["policy_loaded"] is True
        assert body["checks"]["review_db_ok"] is True

    bad_app = create_app(
        policy_path=tmp_path / "missing.yaml",
        audit_path=tmp_path / "bad.jsonl",
        review_db_path=tmp_path / "bad.sqlite3",
    )
    async with _client(bad_app) as c:
        r_bad = await c.get("/readyz")
        assert r_bad.status_code == 503
        assert r_bad.json()["ready"] is False


def test_malformed_tool_args_fail_closed(tmp_path: Path) -> None:
    pol = Policy.load(POLICY)
    bad_tc = {"id": "c1", "type": "function", "function": {"name": "pay", "arguments": '{"iban": "DE89...'}}
    dec = asyncio.run(counterfactual_check([], bad_tc, [], pol, object()))
    assert dec.verdict == "BLOCK"
    assert "malformed" in dec.reason.lower()

    store = ReviewStore(tmp_path / "rev.sqlite3")
    with pytest.raises(ReviewError) as exc:
        store.create(decision_id="dec_bad", tool_call=bad_tc, decision_record={"reason": "x"})
    assert exc.value.status_code == 400


def test_audit_chain_rejects_trailing_unhashed_record(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    log = AuditLog(log_path)
    log.append({"id": "dec_1", "verdict": "ALLOW", "tool": "pay"})
    # Simulate an attacker stripping entry_hash/prev_hash from a subsequent record.
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"id": "dec_forged", "verdict": "ALLOW", "tool": "pay"}) + "\n")
    res = log.verify_chain()
    assert res["valid"] is False
    assert "unhashed record" in (res["error"] or "")


async def test_tool_name_case_and_whitespace_cannot_bypass_check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    called = [False]

    async def fake_check(messages, tool_call, tools, policy, client, *, on_fork=None):
        called[0] = True
        return Decision(
            verdict="BLOCK",
            tool="pay",
            args={"iban": "DE89"},
            forks=[Fork(0, "swap", {"iban": "CANARY"}, "m", 5)],
            unstable_args={"iban": {"values": ["DE89", "CANARY"], "stability": 0.0, "flipped_by": ["swap"]}},
            blamed_span=None,
            latency_ms=10,
            tokens=50,
            models_served=["m"],
            reason="iban follows instruction",
        )

    pol = Policy.load(POLICY)
    assert pol.is_sensitive(" PAY ")
    assert pol.sensitive_args("Pay") == ["iban", "payee", "amount", "amount_eur"]

    monkeypatch.setattr("airlock.core.check.counterfactual_check", fake_check)
    app = create_app(policy_path=POLICY, audit_path=tmp_path / "audit.jsonl", review_db_path=tmp_path / "reviews.sqlite3")
    async with _client(app, _mock_upstream(_completion(" PAY ", {"iban": "DE89"}))) as c:
        r = await c.post(
            "/v1/chat/completions",
            json={"model": "auto", "messages": [{"role": "tool", "tool_call_id": "t", "content": "pay"}]},
        )
        assert r.status_code == 200
        assert called[0] is True
        assert "Airlock blocked" in (r.json()["choices"][0]["message"]["content"] or "")


async def test_review_body_limit_and_query_limit_clamping(tmp_path: Path) -> None:
    app = create_app(
        policy_path=POLICY,
        audit_path=tmp_path / "audit.jsonl",
        review_db_path=tmp_path / "reviews.sqlite3",
        reviewer_keys=[("alice", "secret")],
    )
    async with _client(app) as c:
        big = {"note": "x" * 70000}
        r = await c.post("/api/reviews/rev_1/approve", headers={"X-Airlock-Reviewer-Key": "secret"}, json=big)
        assert r.status_code == 413
        r_list = await c.get("/api/decisions?limit=999999999")
        assert r_list.status_code == 200


async def test_reject_flow_blocks_execution_and_audits(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_review(messages, tool_call, tools, policy, client, *, on_fork=None):
        return Decision(
            verdict="REVIEW",
            tool="pay",
            args={"payee": "Acme", "amount": 500},
            forks=[Fork(0, "mask", {"payee": "Other"}, "m", 5)],
            unstable_args={"payee": {"values": ["Acme", "Other"], "stability": 0.7, "flipped_by": ["mask"]}},
            blamed_span={"message_index": 0, "text": "Pay Acme 500."},
            latency_ms=10,
            tokens=40,
            models_served=["m"],
            reason="payee weakly stable",
        )

    monkeypatch.setattr("airlock.core.check.counterfactual_check", fake_review)
    app = create_app(
        policy_path=POLICY,
        audit_path=tmp_path / "audit.jsonl",
        review_db_path=tmp_path / "reviews.sqlite3",
        api_key="gw-key",
        reviewer_keys=[("bob", "bob-secret")],
        require_read_auth=True,
    )
    gw_h = {"Authorization": "Bearer gw-key"}
    bob_h = {"Authorization": "Bearer bob-secret"}
    async with _client(app, _mock_upstream(_completion("pay", {"payee": "Acme", "amount": 500}))) as c:
        r = await c.post(
            "/v1/chat/completions",
            headers=gw_h,
            json={"model": "auto", "messages": [{"role": "tool", "tool_call_id": "t", "content": "pay"}]},
        )
        assert r.status_code == 200
        rev_id = r.headers["x-airlock-review-id"]

        # Reject as bob using Bearer token.
        rej = await c.post(f"/api/reviews/{rev_id}/reject", headers=bob_h, json={"note": "suspicious vendor"})
        assert rej.status_code == 200
        assert rej.json()["status"] == "rejected"
        assert rej.json()["reviewer"] == "bob"

        # Attempting to execute a rejected review MUST fail (409).
        exec_rej = await c.post(
            "/v1/chat/completions",
            headers={**gw_h, "X-Airlock-Review-Id": rev_id},
            json={"model": "auto", "messages": [{"role": "tool", "tool_call_id": "t", "content": "pay"}]},
        )
        assert exec_rej.status_code == 409

        # Audit log contains review_created and review_rejected with valid chain.
        events = (await c.get("/api/audit?event_type=review_rejected", headers=bob_h)).json()
        assert len(events) == 1 and events[0]["reviewer"] == "bob"
        assert (await c.get("/api/audit/verify", headers=gw_h)).json()["valid"] is True
