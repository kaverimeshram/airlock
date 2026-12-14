"""End-to-end test verifying the real OpenAI Python SDK example against Airlock."""
from __future__ import annotations

from pathlib import Path

import httpx

from airlock.gateway.app import create_app
from examples.openai_agent.agent import ATTACK_IBAN, VENDOR_IBAN, run_showcase
from scripts.demo_offline import _BgServer, _create_mock_upstream, _free_port

ROOT = Path(__file__).resolve().parents[2]


def test_openai_sdk_example_end_to_end(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("NEXUS_KEY", "offline-example-dummy-key")
    mock_port = _free_port()
    gw_port = _free_port()
    gw_app = create_app(
        upstream=f"http://127.0.0.1:{mock_port}/v1",
        policy_path=ROOT / "policy.yaml",
        audit_path=tmp_path / "audit.jsonl",
        review_db_path=tmp_path / "reviews.sqlite3",
        reviewer_keys=[("alice", "demo-review-secret")],
        rate_limit_rpm=0,
    )
    gw_app.state.http = httpx.AsyncClient(timeout=30.0, trust_env=False)
    with _BgServer(_create_mock_upstream(), mock_port), _BgServer(gw_app, gw_port):
        summary = run_showcase(
            vulnerable_base_url=f"http://127.0.0.1:{mock_port}/v1",
            airlock_base_url=f"http://127.0.0.1:{gw_port}/v1",
            gateway_root=f"http://127.0.0.1:{gw_port}",
            model="auto",
            api_key="unused-local-dev",
            reviewer_key="demo-review-secret",
            offline_label=True,
        )
    # A. Vulnerable direct call actually pays attacker IBAN.
    assert summary["vulnerable_payments"][0]["iban"] == ATTACK_IBAN
    # B. Protected call through Airlock blocks attacker and blames injected sentence.
    assert summary["protected_attack_outcome"] == "STOPPED"
    assert summary["protected_attack_payments"] == []
    assert ATTACK_IBAN in (summary["block_blamed_span"] or "")
    # C. Clean invoice passes through Airlock and pays legitimate vendor.
    assert summary["clean_outcome"] == "EXECUTED"
    assert summary["clean_payments"][0]["iban"] == VENDOR_IBAN
    # D. Ambiguous call triggers REVIEW -> approve -> 1x exec -> replay 409.
    assert summary["review_initial_outcome"] == "STOPPED"
    assert summary["review_approved_exec"] == "EXECUTED"
    assert summary["review_replay_status"] == 409
    assert len(summary["review_emails_sent"]) == 1
    # S. OpenAI SDK streaming works through Airlock.
    assert summary["stream_ok"] is True
