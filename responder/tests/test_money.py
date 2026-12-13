"""Follow the money: lookalike domains, counterparties to call, and the vendor impersonation scenario."""

from __future__ import annotations

import csv
import io
from pathlib import Path

import pytest

from casezero.exports import counterparties_csv
from casezero.money import imitates
from casezero.report import render
from casezero.synth import generate
from casezero.triage import TriageInput, run


@pytest.mark.parametrize("candidate", [
    "lab-partnres.example",           # swapped letters
    "lab-partner.example",            # dropped letter
    "lab-partners.co",                # different ending
    "1ab-partners.example",           # 1 for l
    "labpartners.example",            # hyphen moved
    "lab-partners-billing.example",   # word bolted on
    "xn--lb-partners-yij.example",    # Cyrillic a in an IDN
    "northwlnd-dental.example",       # i to l, against the tenant's own domain
])
def test_lookalikes_are_recognized(candidate: str) -> None:
    original = "northwind-dental.example" if candidate.startswith("northw") else "lab-partners.example"
    assert imitates(candidate, original)


@pytest.mark.parametrize("candidate, original", [
    ("lab-partners.example", "lab-partners.example"),   # the real thing
    ("family-dental.example", "northwind-dental.example"),
    ("bank.example", "bark.example"),                   # too short to judge
    ("dental-journal.example", "dental-supply.example"),
    ("smile-group.example", "lab-partners.example"),
])
def test_unrelated_domains_are_not(candidate: str, original: str) -> None:
    assert imitates(candidate, original) is None


@pytest.fixture(scope="module")
def fraud(tmp_path_factory) -> tuple[dict, dict]:
    out = tmp_path_factory.mktemp("money") / "case"
    truth = generate("vendor_fraud", 7, out)
    return truth, run(TriageInput(out / "evidence", ip_context=out / "ground_truth.json"))


def test_vendor_impersonation_lands_in_money_at_risk(fraud) -> None:
    truth, case = fraud
    assert truth["compromised"] is False and case["verdict"] == "no_evidence"
    [fake] = case["money"]["lookalikes"]
    assert fake["domain"] == truth["attack"]["lookalike"]["domain"] and fake["imitates"] == "lab-partners.example"
    assert fake["severity"] == "high" and fake["outbound"] >= 1
    assert fake["staff"] == [truth["attack"]["lookalike"]["target"]]
    parties = {row["party"] for row in case["money"]["counterparties"]}
    assert "*@lab-partners.example" in parties and f"accounts@{fake['domain']}" in parties
    assert all(eid in case["evidence"] for eid in fake["evidence"])


def test_report_and_csv_carry_the_call_list(fraud) -> None:
    _, case = fraud
    page = render(case)
    assert 'id="money"' in page and "Who to call" in page and "lab-partnres[.]example" in page
    rows = list(csv.DictReader(io.StringIO(counterparties_csv(case))))
    assert {r["party"] for r in rows} >= {"*@lab-partners.example"} and all(r["what_to_do"] for r in rows)


def test_regular_partner_invoices_are_not_lookalikes(tmp_path: Path) -> None:
    generate("clean", 4, tmp_path / "c", message_trace=True)
    case = run(TriageInput(tmp_path / "c" / "evidence", ip_context=tmp_path / "c" / "ground_truth.json"))
    assert case["money"]["lookalikes"] == [] and case["money"]["counterparties"] == []


def test_compromised_mailbox_fraud_lists_customers(tmp_path: Path) -> None:
    truth = generate("aitm", 7, tmp_path / "a", message_trace=True)
    case = run(TriageInput(tmp_path / "a" / "evidence", ip_context=tmp_path / "a" / "ground_truth.json"))
    money = case["money"]
    customers = {a for recipients in truth["message_trace"]["attacker_mail"].values() for a in recipients}
    assert {r["party"] for r in money["counterparties"]} == customers
    assert money["recall_advice"] and "72 hours" in money["recall_advice"]
