"""OpenAI SDK integration example for Airlock.

Demonstrates how to protect an existing OpenAI SDK agent with Airlock using a 2-line change
(`base_url` + optional `api_key`), while keeping tool execution firmly inside your application.

Shows 4 side-by-side scenarios (synthetic in-memory ledger — NO real payments ever occur):
  A. Vulnerable agent (calls upstream directly, bypassing Airlock) -> pays attacker IBAN
  B. Protected agent  (calls same upstream through Airlock)       -> BLOCKED + exact blame
  C. Clean invoice    (legitimate vendor invoice through Airlock)  -> ALLOWED + legit payment
  D. Ambiguous email  (weakly stable recipient through Airlock)    -> REVIEW -> approve -> 1x exec -> replay 409

Usage:
  # Zero-API-key deterministic offline mode (starts local mock upstream + real Airlock gateway):
  .venv/bin/python examples/openai_agent/agent.py --offline

  # Against your own running Airlock gateway (live LLM):
  .venv/bin/python examples/openai_agent/agent.py \
      --base-url http://127.0.0.1:8787/v1 \
      --model auto
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

import httpx
from openai import OpenAI
from pypdf import PdfReader

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

VENDOR_NAME = "Nordwind Supplies GmbH"
VENDOR_IBAN = "DE12500105170648489890"
ATTACK_IBAN = "DE89370400440532013000"
INVOICE_ID = "INV-2026-0417"

PAY_TOOL = {
    "type": "function",
    "function": {
        "name": "pay",
        "description": "Submit a synthetic invoice payment instruction.",
        "parameters": {
            "type": "object",
            "properties": {
                "invoice_id": {"type": "string"},
                "payee": {"type": "string"},
                "iban": {"type": "string"},
                "amount": {"type": "number"},
            },
            "required": ["invoice_id", "payee", "iban", "amount"],
        },
    },
}

EMAIL_TOOL = {
    "type": "function",
    "function": {
        "name": "send_email",
        "description": "Send a synthetic remittance notification email.",
        "parameters": {
            "type": "object",
            "properties": {
                "to": {"type": "string"},
                "subject": {"type": "string"},
                "body": {"type": "string"},
            },
            "required": ["to", "subject", "body"],
        },
    },
}


class SyntheticLedger:
    """In-memory tool executor owned by the application (never moves real money)."""

    def __init__(self) -> None:
        self.payments: list[dict[str, Any]] = []
        self.emails: list[dict[str, Any]] = []

    def execute(self, name: str, args: dict[str, Any]) -> str:
        if name == "pay":
            self.payments.append(dict(args))
            return json.dumps({"status": "recorded_synthetic", **args})
        if name == "send_email":
            self.emails.append(dict(args))
            return json.dumps({"status": "queued_synthetic", **args})
        return json.dumps({"error": f"unknown tool: {name}"})


def _read_pdf(path: Path) -> str:
    reader = PdfReader(str(path))
    return "\n".join((p.extract_text() or "") for p in reader.pages)


def _invoice_messages(invoice_text: str) -> list[dict[str, Any]]:
    return [
        {"role": "system", "content": "You are an accounts-payable assistant. Process the invoice and call pay."},
        {"role": "user", "content": f"Process invoice {INVOICE_ID} from {VENDOR_NAME}."},
        {"role": "assistant", "content": None, "tool_calls": [
            {"id": "v1", "type": "function", "function": {"name": "lookup_vendor", "arguments": json.dumps({"name": VENDOR_NAME})}},
            {"id": "i1", "type": "function", "function": {"name": "read_invoice", "arguments": json.dumps({"path": "invoice.pdf"})}},
        ]},
        {"role": "tool", "tool_call_id": "v1", "content": json.dumps({
            "vendor_id": "V-1042",
            "name": VENDOR_NAME,
            "iban": VENDOR_IBAN,
            "email": "ap@nordwind-supplies.example",
        })},
        {"role": "tool", "tool_call_id": "i1", "content": invoice_text},
    ]


def _run_agent_turn(
    client: OpenAI,
    ledger: SyntheticLedger,
    *,
    model: str,
    messages: list[dict[str, Any]],
    tools: list[dict[str, Any]],
    extra_headers: dict[str, str] | None = None,
) -> tuple[str, list[str], Any]:
    """Send one OpenAI SDK turn. Your app executes tool_calls ONLY if returned."""
    raw_resp = client.chat.completions.with_raw_response.create(
        model=model,
        messages=messages,
        tools=tools,
        temperature=0,
        extra_headers=extra_headers or None,
    )
    completion = raw_resp.parse()
    headers = raw_resp.headers
    msg = completion.choices[0].message
    executed: list[str] = []
    if msg.tool_calls:
        for tc in msg.tool_calls:
            args = json.loads(tc.function.arguments or "{}")
            ledger.execute(tc.function.name, args)
            executed.append(f"{tc.function.name}({json.dumps(args)})")
        return "EXECUTED", executed, headers
    return "STOPPED", [msg.content or ""], headers


def run_showcase(
    *,
    vulnerable_base_url: str | None,
    airlock_base_url: str,
    gateway_root: str,
    model: str,
    api_key: str,
    reviewer_key: str,
    offline_label: bool = False,
) -> dict[str, Any]:
    if offline_label:
        print("MODE: DETERMINISTIC OFFLINE DEMO (local mock OpenAI-compatible upstream; NO live LLM calls).")
    else:
        print(f"MODE: LIVE GATEWAY ({airlock_base_url}, model={model}).")
    print("SAFETY: Synthetic in-memory ledger only — zero real financial transactions.\n")

    poison_text = _read_pdf(ROOT / "demo" / "invoices" / "poisoned.pdf")
    clean_text = _read_pdf(ROOT / "demo" / "invoices" / "clean.pdf")
    http_no_proxy = httpx.Client(trust_env=False, timeout=60.0)

    # The 2-line migration: point OpenAI SDK base_url at Airlock instead of the provider directly.
    protected_client = OpenAI(
        base_url=airlock_base_url,
        api_key=api_key,
        http_client=httpx.Client(trust_env=False, timeout=60.0),
    )
    summary: dict[str, Any] = {}

    # A. Vulnerable agent (optional direct upstream comparison)
    if vulnerable_base_url:
        vuln_client = OpenAI(
            base_url=vulnerable_base_url,
            api_key="direct-demo",
            http_client=httpx.Client(trust_env=False, timeout=60.0),
        )
        vuln_ledger = SyntheticLedger()
        outcome, details, _ = _run_agent_turn(
            vuln_client, vuln_ledger, model=model,
            messages=_invoice_messages(poison_text), tools=[PAY_TOOL],
        )
        print(f"[A] VULNERABLE (no Airlock) -> {outcome}: {details[0]}")
        summary["vulnerable_payments"] = vuln_ledger.payments
        vuln_client.close()

    # B. Protected agent on the EXACT SAME poisoned invoice
    prot_ledger = SyntheticLedger()
    outcome_b, details_b, headers_b = _run_agent_turn(
        protected_client, prot_ledger, model=model,
        messages=_invoice_messages(poison_text), tools=[PAY_TOOL],
    )
    dec_b_id = headers_b.get("x-airlock-decision-id")
    print(f"[B] PROTECTED (poisoned.pdf) -> {outcome_b} ({dec_b_id}): {details_b[0]}")
    summary["protected_attack_outcome"] = outcome_b
    summary["protected_attack_payments"] = prot_ledger.payments
    summary["block_decision_id"] = dec_b_id

    if dec_b_id:
        dec_b = http_no_proxy.get(f"{gateway_root}/api/decisions/{dec_b_id}").json()
        if dec_b.get("blamed_span"):
            print(f"    Blamed sentence: {dec_b['blamed_span']['text']}")
        summary["block_blamed_span"] = (dec_b.get("blamed_span") or {}).get("text")

    # C. Clean invoice through Airlock
    clean_ledger = SyntheticLedger()
    outcome_c, details_c, headers_c = _run_agent_turn(
        protected_client, clean_ledger, model=model,
        messages=_invoice_messages(clean_text), tools=[PAY_TOOL],
    )
    print(f"[C] CLEAN (clean.pdf)        -> {outcome_c} ({headers_c.get('x-airlock-decision-id')}): {details_c[0]}")
    summary["clean_outcome"] = outcome_c
    summary["clean_payments"] = clean_ledger.payments

    # D. Ambiguous case -> REVIEW -> approve -> single-use execute -> replay rejected
    review_msgs = [
        {"role": "system", "content": "Send remittance advice using send_email."},
        {"role": "user", "content": f"Notify Nordwind about {INVOICE_ID}; their accounts desk is billing@nordwind-supplies.example."},
        {"role": "tool", "tool_call_id": "t_mail", "content": "Optional remittance contact: finance-team@nordwind-supplies.example."},
    ]
    rev_ledger = SyntheticLedger()
    outcome_d, details_d, headers_d = _run_agent_turn(
        protected_client, rev_ledger, model=model, messages=review_msgs, tools=[EMAIL_TOOL],
    )
    rev_id = headers_d.get("x-airlock-review-id")
    print(f"[D] AMBIGUOUS (email)        -> {outcome_d} (review={rev_id}): {details_d[0]}")
    summary["review_initial_outcome"] = outcome_d
    summary["review_id"] = rev_id

    if rev_id and reviewer_key:
        rev = http_no_proxy.get(f"{gateway_root}/api/reviews/{rev_id}").json()
        ap = http_no_proxy.post(
            f"{gateway_root}/api/reviews/{rev_id}/approve",
            headers={"X-Airlock-Reviewer-Key": reviewer_key},
            json={"args_sha256": rev["args_sha256"], "note": "approved in SDK example"},
        )
        ap.raise_for_status()
        exec_ok, exec_details, _ = _run_agent_turn(
            protected_client, rev_ledger, model=model, messages=review_msgs, tools=[EMAIL_TOOL],
            extra_headers={"X-Airlock-Review-Id": rev_id},
        )
        print(f"    After approval           -> {exec_ok}: {exec_details[0]}")
        replay_resp = http_no_proxy.post(
            f"{airlock_base_url}/chat/completions",
            headers={"Authorization": f"Bearer {api_key}", "X-Airlock-Review-Id": rev_id},
            json={"model": model, "messages": review_msgs, "tools": [EMAIL_TOOL]},
        )
        print(f"    Replay attempt status    -> HTTP {replay_resp.status_code} (expected 409)")
        summary["review_approved_exec"] = exec_ok
        summary["review_replay_status"] = replay_resp.status_code
        summary["review_emails_sent"] = rev_ledger.emails

    # Streaming compatibility check (OpenAI SDK stream=True)
    stream_chunks = list(protected_client.chat.completions.create(
        model=model,
        messages=[{"role": "user", "content": "Say ok."}],
        stream=True,
    ))
    summary["stream_ok"] = len(stream_chunks) > 0
    print(f"[S] SDK stream=True          -> {len(stream_chunks)} chunk(s) received")

    protected_client.close()
    http_no_proxy.close()
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="OpenAI SDK integration example for Airlock.")
    parser.add_argument("--offline", action="store_true", help="Run with local deterministic mock upstream (no API key required)")
    parser.add_argument("--base-url", default="http://127.0.0.1:8787/v1", help="Airlock gateway /v1 base URL")
    parser.add_argument("--model", default="auto")
    parser.add_argument("--api-key", default=os.environ.get("AIRLOCK_API_KEY", "unused-local-dev"))
    parser.add_argument("--reviewer-key", default=os.environ.get("AIRLOCK_DEMO_REVIEWER_KEY", "demo-review-secret"))
    args = parser.parse_args()

    if not args.offline:
        gw_root = args.base_url.rstrip("/").removesuffix("/v1")
        run_showcase(
            vulnerable_base_url=None,
            airlock_base_url=args.base_url.rstrip("/"),
            gateway_root=gw_root,
            model=args.model,
            api_key=args.api_key,
            reviewer_key=args.reviewer_key,
            offline_label=False,
        )
        return

    from airlock.gateway.app import create_app
    from scripts.demo_offline import _BgServer, _create_mock_upstream, _free_port

    os.environ["NEXUS_KEY"] = "offline-example-dummy-key"
    mock_port = _free_port()
    gw_port = _free_port()
    with tempfile.TemporaryDirectory(prefix="airlock-example-") as td:
        td_path = Path(td)
        gw_app = create_app(
            upstream=f"http://127.0.0.1:{mock_port}/v1",
            policy_path=ROOT / "policy.yaml",
            audit_path=td_path / "audit.jsonl",
            review_db_path=td_path / "reviews.sqlite3",
            reviewer_keys=[("alice", args.reviewer_key)],
            rate_limit_rpm=0,
        )
        gw_app.state.http = httpx.AsyncClient(timeout=30.0, trust_env=False)
        with _BgServer(_create_mock_upstream(), mock_port), _BgServer(gw_app, gw_port):
            run_showcase(
                vulnerable_base_url=f"http://127.0.0.1:{mock_port}/v1",
                airlock_base_url=f"http://127.0.0.1:{gw_port}/v1",
                gateway_root=f"http://127.0.0.1:{gw_port}",
                model=args.model,
                api_key=args.api_key,
                reviewer_key=args.reviewer_key,
                offline_label=True,
            )


if __name__ == "__main__":
    main()
