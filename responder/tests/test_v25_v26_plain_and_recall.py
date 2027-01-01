"""v25: the report a first-timer can follow. v26: the bank recall pack."""

from datetime import datetime, timedelta, timezone
from decimal import Decimal

import pytest

from casezero import cli, plain, recall
from casezero.report import render
from casezero.synth import generate
from casezero.synth.tenant import SCENARIOS
from casezero.triage import TriageInput, run

JARGON = ("oauth", "refresh token", "aitm", "ual", "conditional access", "persistence", "ioc", "exfil", "tenant", "payload", "c2")


def case_for(scenario, tmp, seed=7):
    generate(scenario, seed, tmp, message_trace=True, snapshot=True)
    return run(TriageInput(evidence=tmp / "evidence", ip_context=tmp / "ground_truth.json"))


@pytest.fixture(scope="module")
def cases(tmp_path_factory):
    return {s: case_for(s, tmp_path_factory.mktemp(s)) for s in SCENARIOS}


def test_every_attack_gets_a_story_and_steps_without_jargon(cases):
    for scenario, case in cases.items():
        told = plain.explain(case)
        if case["verdict"] not in ("confirmed", "likely"):
            continue
        assert told["headline"].startswith("Someone got into"), scenario
        assert told["people"][0]["story"], scenario
        assert len(told["steps"]) >= 2, scenario
        words = " ".join([told["headline"], *(s["text"] for p in told["people"] for s in p["story"]), *(s["do"] for s in told["steps"])]).lower()
        assert not [j for j in JARGON if f" {j} " in f" {words} "], scenario
        assert "{" not in words, scenario


def test_every_sentence_rests_on_evidence_in_the_report(cases):
    page = render(cases["aitm"])
    for person in plain.explain(cases["aitm"])["people"]:
        for sentence in person["story"]:
            assert sentence["evidence"] and f'href="#ev-{sentence["evidence"][0]}"' in page


def test_clean_is_not_called_safe(tmp_path):
    told = plain.explain(case_for("clean", tmp_path))
    assert told["steps"] == [] and "not a guarantee" in told["detail"]


def test_fraud_without_a_stolen_account_is_not_called_all_clear(cases):
    assert "posing as lab-partners.example" in plain.explain(cases["vendor_fraud"])["headline"]
    assert "pretends to come from your own company" in plain.explain(cases["direct_send"])["headline"]


def test_money_comes_first(cases):
    steps = plain.explain(cases["aitm"])["steps"]
    assert "do not pay" in steps[0]["do"]
    payroll = plain.explain(cases["payroll_diversion"])["steps"]
    assert payroll[0]["do"].startswith("Phone payroll")


def test_possible_is_never_told_as_fact(cases):
    case = {**cases["aitm"], "verdict": "possible", "accounts": [{**a, "verdict": "possible"} if a["verdict"] == "confirmed" else a for a in cases["aitm"]["accounts"]]}
    told = plain.explain(case)
    assert "may be harmless" in told["headline"] and told["steps"][0]["do"].startswith("Ask ")


def test_hostile_names_stay_text(cases):
    case = {**cases["aitm"], "accounts": [{**a, "user": "<img src=x onerror=alert(1)>@x.example"} if a["verdict"] == "confirmed" else a for a in cases["aitm"]["accounts"]]}
    assert "<img src=x" not in render(case)


NOW = datetime(2026, 11, 13, 10, 0, tzinfo=timezone.utc)


def paid(**kw):
    return recall.payment(kw.pop("amount", "48,200.00"), kw.pop("sent", "2026-11-12T14:30"), **kw)


@pytest.mark.parametrize("text, value", [("48200", "48200.00"), ("$48,200.50", "48200.50"), ("1,234,567", "1234567.00")])
def test_amounts(text, value):
    assert recall.parse_amount(text) == Decimal(value)


@pytest.mark.parametrize("text", ["48.200,00", "12,5", "0", "-5", "", "nan", "1e999999999"])
def test_unclear_amounts_are_refused(text):
    with pytest.raises(ValueError):
        recall.parse_amount(text)


def test_the_clock():
    assert recall.clock(paid(), NOW)["hours_left"] == 52
    late = recall.clock(paid(), NOW + timedelta(days=4))
    assert not late["urgent"] and "Ask anyway" in late["text"]
    with pytest.raises(ValueError, match="future"):
        recall.clock(paid(sent="2026-12-01T00:00"), NOW)


def test_account_numbers_are_kept_out():
    with pytest.raises(ValueError, match="account number"):
        paid(payee="Lab Partners 000123456789")
    pack = recall.build(paid(payee="Lab Partners"), NOW)
    assert "fill in by hand" in pack["request"]


def test_foreign_payments_mention_the_rapid_response_program():
    assert any("Rapid Response" in s for s in recall.build(paid(payee_country="Hong Kong"), NOW)["script"])
    assert not any("Rapid Response" in s for s in recall.build(paid(payee_country="United States"), NOW)["script"])


def test_the_bank_reads_the_payers_own_time():
    pack = recall.build(paid(sent="2026-11-12T09:30", zone="-05:00"), NOW)
    assert "2026-11-12 09:30 (UTC-05:00)" in pack["request"] and pack["clock"]["hours_left"] == 52


def test_the_case_supports_the_request(cases):
    with_case = recall.build(paid(), NOW, case=cases["aitm"])["request"]
    assert "Our mail logs show" in with_case and "unauthorized access from" in with_case
    assert "Our mail logs show" not in recall.build(paid(), NOW)["request"]


def test_commands(tmp_path, capsys, cases, monkeypatch):
    import json

    (tmp_path / "case.json").write_text(json.dumps(cases["aitm"]), encoding="utf-8")
    assert cli.main(["explain", str(tmp_path)]) == 0
    assert "Do this now" in capsys.readouterr().out
    sent = (datetime.now(timezone.utc) - timedelta(hours=5)).strftime("%Y-%m-%dT%H:%MZ")
    assert cli.main(["recall", "--amount", "900", "--sent", sent, "--case", str(tmp_path), "--out", str(tmp_path / "r")]) == 0
    assert "Nothing was sent" in capsys.readouterr().out
    assert (tmp_path / "r" / "2-recall-request.txt").is_file()
    assert cli.main(["explain", str(tmp_path / "nope")]) == 1
