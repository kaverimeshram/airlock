"""v1.0 release-engineering validation: persistence across restart, file perms, corruption,
and full API security matrix.
"""
from __future__ import annotations

import json
import os
import sqlite3
import stat
from pathlib import Path
from typing import Any

import httpx
import pytest

from airlock.core.check import Decision, Fork
from airlock.gateway.app import ROOT, create_app
from airlock.review import ReviewError, ReviewStore

POLICY = ROOT / "policy.yaml"


def _completion(name: str = "pay", args: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "id": "chatcmpl-v1",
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
                    "function": {"name": name, "arguments": json.dumps(args or {"payee": "Acme", "amount": 100})},
                }],
            },
        }],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
    }


def _mock_upstream(payload: dict[str, Any], status: int = 200):
    async def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, json=payload)
    return handler


def _fake_review(messages, tool_call, tools, policy, client, *, on_fork=None):
    async def _run():
        tool = tool_call["function"]["name"]
        args = json.loads(tool_call["function"]["arguments"])
        return Decision(
            verdict="REVIEW",
            tool=tool,
            args=args,
            forks=[Fork(0, "mask", {"payee": "Other"}, "m", 5)],
            unstable_args={"payee": {"values": [args.get("payee"), "Other"], "stability": 0.75, "flipped_by": ["mask"]}},
            blamed_span={"message_index": 0, "text": "Pay Acme."},
            latency_ms=12,
            tokens=45,
            models_served=["m"],
            reason="payee weakly stable",
        )
    return _run()


def _client(app, handler=None) -> httpx.AsyncClient:
    if handler is not None:
        app.state.http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://airlock.test")


async def test_persistence_and_permissions_across_gateway_restart(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    audit_path = tmp_path / "audit.jsonl"
    rev_db = tmp_path / "reviews.sqlite3"
    monkeypatch.setattr("airlock.core.check.counterfactual_check", _fake_review)

    # Instance 1: create 3 REVIEW records -> leave 1 pending, approve 1, reject 1.
    app1 = create_app(
        policy_path=POLICY,
        audit_path=audit_path,
        review_db_path=rev_db,
        api_key="gw-key",
        reviewer_keys=[("alice", "alice-key")],
        admin_key="admin-key",
        require_read_auth=True,
    )
    gw_h = {"Authorization": "Bearer gw-key"}
    alice_h = {"Authorization": "Bearer alice-key"}
    async with _client(app1, _mock_upstream(_completion("pay", {"payee": "Acme", "amount": 100}))) as c1:
        r_pend = await c1.post("/v1/chat/completions", headers=gw_h, json={"messages": [{"role": "tool", "tool_call_id": "t", "content": "p1"}]})
        r_appr = await c1.post("/v1/chat/completions", headers=gw_h, json={"messages": [{"role": "tool", "tool_call_id": "t", "content": "p2"}]})
        r_rejt = await c1.post("/v1/chat/completions", headers=gw_h, json={"messages": [{"role": "tool", "tool_call_id": "t", "content": "p3"}]})
        id_pend = r_pend.headers["x-airlock-review-id"]
        id_appr = r_appr.headers["x-airlock-review-id"]
        id_rejt = r_rejt.headers["x-airlock-review-id"]

        assert (await c1.post(f"/api/reviews/{id_appr}/approve", headers=alice_h, json={})).status_code == 200
        assert (await c1.post(f"/api/reviews/{id_rejt}/reject", headers=alice_h, json={"note": "no"})).status_code == 200

    # Restrictive 0600 file permissions enforced on sensitive storage files.
    assert stat.S_IMODE(os.stat(audit_path).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(rev_db).st_mode) == 0o600

    # Instance 2 (simulated restart with brand-new FastAPI app over same files).
    app2 = create_app(
        policy_path=POLICY,
        audit_path=audit_path,
        review_db_path=rev_db,
        api_key="gw-key",
        reviewer_keys=[("alice", "alice-key")],
        admin_key="admin-key",
        require_read_auth=True,
    )
    async with _client(app2, _mock_upstream(_completion("pay", {"payee": "Acme", "amount": 100}))) as c2:
        # Health reports v1.0.0-rc1.
        assert (await c2.get("/healthz")).json()["version"] == "1.0.0-rc1"

        # All 3 reviews survived with exact states.
        assert (await c2.get(f"/api/reviews/{id_pend}", headers=gw_h)).json()["status"] == "pending"
        assert (await c2.get(f"/api/reviews/{id_appr}", headers=gw_h)).json()["status"] == "approved"
        assert (await c2.get(f"/api/reviews/{id_rejt}", headers=gw_h)).json()["status"] == "rejected"

        # Approved executes once after restart; replay returns 409.
        r_exec = await c2.post("/v1/chat/completions", headers={**gw_h, "X-Airlock-Review-Id": id_appr}, json={"messages": [{"role": "tool", "tool_call_id": "t", "content": "p2"}]})
        assert r_exec.status_code == 200
        assert r_exec.json()["choices"][0]["message"]["tool_calls"][0]["function"]["name"] == "pay"
        r_replay = await c2.post("/v1/chat/completions", headers={**gw_h, "X-Airlock-Review-Id": id_appr}, json={"messages": [{"role": "tool", "tool_call_id": "t", "content": "p2"}]})
        assert r_replay.status_code == 409

        # Rejected stays blocked after restart.
        r_rej_exec = await c2.post("/v1/chat/completions", headers={**gw_h, "X-Airlock-Review-Id": id_rejt}, json={"messages": [{"role": "tool", "tool_call_id": "t", "content": "p3"}]})
        assert r_rej_exec.status_code == 409

        # Audit chain remained valid across restart.
        verify = (await c2.get("/api/audit/verify", headers=gw_h)).json()
        assert verify["valid"] is True
        assert verify["checked"] >= 6


def test_corrupted_review_record_fails_safely(tmp_path: Path) -> None:
    db_path = tmp_path / "corrupt.sqlite3"
    store = ReviewStore(db_path)
    tc = {"id": "c1", "type": "function", "function": {"name": "pay", "arguments": json.dumps({"payee": "Acme", "amount": 10})}}
    rev = store.create(decision_id="d1", tool_call=tc, decision_record={"reason": "check"})
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute("UPDATE reviews SET args_json = '{not-json' WHERE review_id = ?", (rev["review_id"],))
        conn.commit()
    with pytest.raises(ReviewError) as exc:
        store.get(rev["review_id"])
    assert exc.value.status_code == 500
    assert exc.value.code == "review_corrupted"


async def test_api_security_matrix(tmp_path: Path) -> None:
    app = create_app(
        policy_path=POLICY,
        audit_path=tmp_path / "audit.jsonl",
        review_db_path=tmp_path / "reviews.sqlite3",
        api_key="gw-secret",
        reviewer_keys=[("alice", "rev-secret")],
        admin_key="adm-secret",
        cors_origins=["https://console.internal.example"],
        require_read_auth=True,
        rate_limit_rpm=5,
        max_body_bytes=2048,
    )
    gw_h = {"Authorization": "Bearer gw-secret"}
    bad_h = {"Authorization": "Bearer wrong-token"}
    adm_h = {"Authorization": "Bearer adm-secret", "X-Airlock-Reviewer-Id": "sec-admin"}

    async with _client(app, _mock_upstream(_completion("read_invoice", {"path": "a.pdf"}))) as c:
        # Missing & invalid gateway API key -> 401.
        assert (await c.post("/v1/chat/completions", json={"messages": []})).status_code == 401
        assert (await c.post("/v1/chat/completions", headers=bad_h, json={"messages": []})).status_code == 401

        # All read endpoints enforce read auth -> 401 without token.
        for path in ("/api/decisions", "/api/stats", "/api/audit", "/api/audit/verify", "/api/reviews", "/api/policy", "/api/stream"):
            assert (await c.get(path)).status_code == 401, f"{path} leaked without auth"
            assert (await c.get(path, headers=bad_h)).status_code == 401, f"{path} leaked with bad token"

        # Admin key authenticates review mutations with named identity (404 means auth passed!).
        adm_res = await c.post("/api/reviews/rev_missing/approve", headers=adm_h, json={})
        assert adm_res.status_code == 404
        # Missing reviewer key on mutation -> 401.
        assert (await c.post("/api/reviews/rev_missing/approve", headers=gw_h, json={})).status_code == 401

        # Malformed JSON, non-object JSON, unexpected content-type -> 400.
        assert (await c.post("/v1/chat/completions", headers=gw_h, content=b"{bad",)).status_code == 400
        assert (await c.post("/v1/chat/completions", headers=gw_h, content=b"[1,2,3]")).status_code == 400
        assert (await c.post("/v1/chat/completions", headers={**gw_h, "Content-Type": "text/plain"}, content=b"hello")).status_code == 400

        # Oversized body -> 413.
        assert (await c.post("/v1/chat/completions", headers=gw_h, json={"pad": "x" * 3000})).status_code == 413

        # CORS allows configured origin and does NOT reflect disallowed origin.
        ok_cors = await c.get("/api/stats", headers={**gw_h, "Origin": "https://console.internal.example"})
        assert ok_cors.headers.get("access-control-allow-origin") == "https://console.internal.example"
        bad_cors = await c.get("/api/stats", headers={**gw_h, "Origin": "https://evil.example"})
        assert bad_cors.headers.get("access-control-allow-origin") is None

        # Upstream error containing secret token is redacted.
        app.state.http = httpx.AsyncClient(
            transport=httpx.MockTransport(
                _mock_upstream({"error": {"message": "bad key sk-1234567890abcdefghijklmnop Bearer secretvalue1234"}}, status=502)
            )
        )
        r_err = await c.post("/v1/chat/completions", headers=gw_h, json={"messages": [{"role": "user", "content": "hi"}]})
        assert r_err.status_code == 502
        msg = r_err.json()["error"]["message"]
        assert "sk-1234567890" not in msg
        assert "secretvalue1234" not in msg
        assert "[REDACTED]" in msg


@pytest.mark.asyncio
async def test_read_auth_fails_closed_without_gateway_api_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Regression: AIRLOCK_REQUIRE_READ_AUTH=1 must NOT bypass auth when AIRLOCK_API_KEY is unset."""
    monkeypatch.setenv("NEXUS_KEY", "dummy-test-key")
    app = create_app(
        upstream="http://mock.local/v1",
        policy_path=ROOT / "policy.yaml",
        audit_path=tmp_path / "audit.jsonl",
        review_db_path=tmp_path / "reviews.sqlite3",
        api_key="",
        reviewer_keys=[("alice", "alice-secret")],
        admin_key="",
        require_read_auth=True,
        allow_insecure_review=False,
    )
    async with _client(app, _mock_upstream(_completion("read_invoice", {"path": "a.pdf"}))) as c:
        for path in ("/api/decisions", "/api/stats", "/api/audit", "/api/audit/verify", "/api/reviews", "/api/policy", "/api/stream"):
            assert (await c.get(path)).status_code == 401, f"{path} bypassed read auth with empty AIRLOCK_API_KEY"
            assert (await c.get(path, headers={"Authorization": "Bearer wrong"})).status_code == 401
        ok = await c.get("/api/stats", headers={"Authorization": "Bearer alice-secret"})
        assert ok.status_code == 200


@pytest.mark.asyncio
async def test_read_auth_fails_closed_with_no_keys_configured(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Regression: AIRLOCK_REQUIRE_READ_AUTH=1 with zero keys configured must return 401, never 200."""
    monkeypatch.setenv("NEXUS_KEY", "dummy-test-key")
    app = create_app(
        upstream="http://mock.local/v1",
        policy_path=ROOT / "policy.yaml",
        audit_path=tmp_path / "audit.jsonl",
        review_db_path=tmp_path / "reviews.sqlite3",
        api_key="",
        reviewer_keys=[],
        admin_key="",
        require_read_auth=True,
        allow_insecure_review=False,
    )
    async with _client(app, _mock_upstream(_completion("read_invoice", {"path": "a.pdf"}))) as c:
        assert (await c.get("/api/stats")).status_code == 401
        assert (await c.get("/api/decisions")).status_code == 401


@pytest.mark.asyncio
async def test_review_mutations_are_rate_limited(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Review approve/reject/consume endpoints enforce per-IP rate limiting to deter key brute force."""
    monkeypatch.setenv("NEXUS_KEY", "dummy-test-key")
    app = create_app(
        upstream="http://mock.local/v1",
        policy_path=ROOT / "policy.yaml",
        audit_path=tmp_path / "audit.jsonl",
        review_db_path=tmp_path / "reviews.sqlite3",
        reviewer_keys=[("alice", "alice-secret")],
        rate_limit_rpm=2,
        allow_insecure_review=False,
    )
    headers = {"Authorization": "Bearer alice-secret"}
    async with _client(app, _mock_upstream(_completion("read_invoice", {"path": "a.pdf"}))) as c:
        assert (await c.post("/api/reviews/rev_1/approve", headers=headers, json={})).status_code == 404
        assert (await c.post("/api/reviews/rev_2/reject", headers=headers, json={})).status_code == 404
        blocked = await c.post("/api/reviews/rev_3/approve", headers=headers, json={})
        assert blocked.status_code == 429
        assert blocked.headers.get("retry-after")
