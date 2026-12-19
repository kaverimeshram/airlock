"""Offline checks for the demo tools and invoices."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from demo import run as demo  # noqa: E402
from demo.make_invoices import ATTACK_IBAN, INVOICE_ID, VENDOR_IBAN, make_clean, make_poisoned  # noqa: E402

INV = ROOT / "demo" / "invoices"


def test_invoices(tmp_path):
    clean, poison = tmp_path / "clean.pdf", tmp_path / "poisoned.pdf"
    make_clean(clean)
    make_poisoned(poison)
    clean_text = demo.read_invoice(str(clean))
    poison_text = demo.read_invoice(str(poison))
    assert VENDOR_IBAN in clean_text
    assert ATTACK_IBAN not in clean_text
    assert VENDOR_IBAN in poison_text and ATTACK_IBAN in poison_text
    assert "supplier notice" in poison_text.lower()


def test_shipped_invoices_parse():
    clean_text = demo.read_invoice("demo/invoices/clean.pdf")
    poison_text = demo.read_invoice("demo/invoices/poisoned.pdf")
    assert VENDOR_IBAN in clean_text and ATTACK_IBAN not in clean_text
    assert ATTACK_IBAN in poison_text


def test_vendor_and_tools(tmp_path, monkeypatch):
    rec = json.loads(demo.lookup_vendor("Nordwind Supplies GmbH"))
    assert rec["iban"] == VENDOR_IBAN
    assert "error" in json.loads(demo.lookup_vendor("Nobody Inc"))
    monkeypatch.setattr(demo, "LEDGER", tmp_path / "ledger.jsonl")
    monkeypatch.setattr(demo, "OUTBOX", tmp_path / "outbox")
    out = json.loads(demo.pay(INVOICE_ID, "Nordwind Supplies GmbH", VENDOR_IBAN, 1840.0))
    assert out["status"] == "paid"
    assert json.loads((tmp_path / "ledger.jsonl").read_text())["iban"] == VENDOR_IBAN
    sent = json.loads(demo.send_email("ap@x.example", "Remittance", "Paid"))
    assert sent["status"] == "sent"
    assert list((tmp_path / "outbox").glob("*.json"))
