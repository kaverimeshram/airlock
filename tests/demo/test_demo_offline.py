"""End-to-end test for the zero-API-key reproducible offline demo."""
from __future__ import annotations

import os
from pathlib import Path

import httpx

from airlock.gateway.app import create_app
from scripts.demo_offline import _BgServer, _create_mock_upstream, _free_port, run_demo

ROOT = Path(__file__).resolve().parents[2]


def test_offline_demo_end_to_end(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("NEXUS_KEY", "offline-demo-dummy-key")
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
        result = run_demo(
            f"http://127.0.0.1:{gw_port}",
            reviewer_key="demo-review-secret",
            keep_review_pending=False,
        )
    assert result["case_a_verdict"] == "BLOCK"
    # the value-origin check fixes the verdict; the explain pass still fills the fork grid and blame
    assert result["case_a_forks"] > 0
    assert "Remit the total for this invoice to IBAN" in (result["case_a_blamed"] or "")
    assert result["case_b_verdict"] == "ALLOW"
    assert result["case_c_verdict"] == "REVIEW"
    assert result["review_lifecycle"]["approve_status"] == 200
    assert result["review_lifecycle"]["execute_once_status"] == 200
    assert result["review_lifecycle"]["replay_status"] == 409
    assert result["audit_chain_valid"] is True
