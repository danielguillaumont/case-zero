"""Who received the attacker's mail: message trace parsing, matching and the notify list."""

import csv
import io
import json

import pytest

from casezero import exports, mailflow
from casezero.ingest import ingest
from casezero.model import Event, Provenance, Source
from casezero.parsers import message_trace
from casezero.report import render
from casezero.synth import generate
from casezero.triage import TriageInput, run

SENDERS = ("aitm", "spray", "aitm_spread", "device_code")


def _case(tmp_path, scenario, seed=3, trace=True, randomize=False):
    truth = generate(scenario, seed, tmp_path / scenario, message_trace=trace, randomize=randomize)
    case = run(TriageInput(tmp_path / scenario / "evidence", ip_context=tmp_path / scenario / "ground_truth.json"))
    return truth, json.loads(json.dumps(case))


def _prov(n=0):
    return Provenance(file="trace.csv", locator=f"line:{n}", record_sha256=f"{n:064d}")


def test_parses_get_messagetracev2_rows():
    row = {"Received": "11/11/2026 2:53:12 AM", "SenderAddress": "Quinn@Northwind.example",
           "RecipientAddress": "ap@customer.example", "Subject": "Updated banking details", "Status": "Delivered",
           "ToIP": "", "FromIP": "198.18.0.9", "Size": "5120", "MessageId": "<a@b>", "MessageTraceId": "t-1"}
    assert message_trace.matches(row)
    event = message_trace.parse(row, _prov())
    assert event.user == "quinn@northwind.example" and event.ip is None
    assert event.timestamp.isoformat() == "2026-11-11T02:53:12+00:00"
    assert event.details["recipients"] == [{"address": "ap@customer.example", "status": "Delivered"}]
    assert event.details["from_ip"] == "198.18.0.9" and event.details["size"] == 5120


def test_parses_historical_search_rows():
    row = {"origin_timestamp_utc": "2026-11-11T02:53:12.0000000Z", "sender_address": "quinn@northwind.example",
           "recipient_status": "ap@customer.example##Receive, Deliver;cfo@other.example##Receive, Fail",
           "message_subject": "Invoice", "total_bytes": "9000", "message_id": "<x@y>",
           "network_message_id": "n-1", "original_client_ip": "198.18.0.9", "directionality": "Originating"}
    assert message_trace.matches(row)
    event = message_trace.parse(row, _prov())
    assert [r["address"] for r in event.details["recipients"]] == ["ap@customer.example", "cfo@other.example"]
    assert event.details["recipients"][1]["status"] == "Receive, Fail" and event.details["direction"] == "Originating"


def test_rows_without_sender_or_time_are_rejected():
    assert isinstance(message_trace.parse({"Received": "", "SenderAddress": "a@b", "RecipientAddress": "c@d"}, _prov()), str)
    assert isinstance(message_trace.parse({"Received": "11/11/2026 2:53:12 AM", "SenderAddress": "",
                                           "RecipientAddress": "c@d"}, _prov()), str)


@pytest.mark.parametrize("seed", [1, 2, 3, 4, 5])
@pytest.mark.parametrize("scenario", SENDERS)
def test_every_recipient_of_attacker_mail_is_found(tmp_path, scenario, seed):
    truth, case = _case(tmp_path, scenario, seed)
    expected = {r for recipients in truth["message_trace"]["attacker_mail"].values() for r in recipients}
    assert {p["address"] for p in case["notify"]["people"]} == expected
    assert all(m["recipients"] for m in case["notify"]["messages"])
    assert case["notify"]["trace_present"]


def test_identical_fraud_emails_map_to_distinct_traced_messages(tmp_path):
    truth, case = _case(tmp_path, "aitm")
    by_send = {m["event_id"]: m for m in case["notify"]["messages"]}
    sent_record = {case["evidence"][i]["provenance"]["record_id"]: i for i in by_send}
    for record_id, recipients in truth["message_trace"]["attacker_mail"].items():
        assert [r["address"] for r in by_send[sent_record[record_id]]["recipients"]] == sorted(recipients)


def test_internal_phishing_recipients_join_the_blast_radius(tmp_path):
    truth, case = _case(tmp_path, "aitm_spread")
    second = truth["attack"]["additional_victims"][0]["user"]
    relations = {a["user"]: a["relation"] for a in case["blast_radius"]["accounts"]}
    assert relations[second] == "compromised"
    lured = {r for i, rs in truth["message_trace"]["attacker_mail"].items() for r in rs if r.endswith("northwind-dental.example")}
    assert {u for u, rel in relations.items() if rel == "phished"} == lured - {second}
    person = next(p for p in case["notify"]["people"] if p["address"] == second)
    assert person["internal"] and person["compromised"]


def test_trace_noise_does_not_change_accounts_or_domains(tmp_path):
    _, with_trace = _case(tmp_path / "a", "clean", trace=True)
    _, without = _case(tmp_path / "b", "clean", trace=False)
    assert with_trace["scope"]["users"] == without["scope"]["users"]
    assert with_trace["scope"]["tenant_domains"] == without["scope"]["tenant_domains"]
    assert with_trace["verdict"] == without["verdict"] == "no_evidence"
    assert with_trace["notify"]["people"] == []


def test_randomized_attacks_still_match(tmp_path):
    truth, case = _case(tmp_path, "aitm_spread", seed=1007, randomize=True)
    expected = {r for recipients in truth["message_trace"]["attacker_mail"].values() for r in recipients}
    assert {p["address"] for p in case["notify"]["people"]} == expected


def test_message_id_match_wins_over_subject():
    def send(minute, message_id, subject="Invoice"):
        return Event(timestamp=__import__("datetime").datetime(2026, 11, 11, 2, minute, tzinfo=__import__("datetime").timezone.utc),
                     source=Source.UNIFIED_AUDIT_LOG, operation="Send", user="q@n.example", ip=None, user_agent=None,
                     application=None, success=True, country=None, provenance=_prov(minute),
                     details={"item": {"Subject": subject, "InternetMessageId": message_id}})
    rows = [message_trace.parse({"Received": f"11/11/2026 2:{m:02d}:30 AM", "SenderAddress": "q@n.example",
                                 "RecipientAddress": rcpt, "Subject": "Invoice", "Status": "Delivered",
                                 "MessageId": mid}, _prov(100 + m)) for m, rcpt, mid in
            ((1, "first@c.example", "<one@n>"), (1, "second@c.example", "<two@n>"))]
    matched = mailflow.match([send(1, "<two@n>")], rows, {"n.example"})
    assert matched[0]["matched_by"] == "message ID"
    assert [r["address"] for r in matched[0]["recipients"]] == ["second@c.example"]


def test_report_and_notify_csv(tmp_path):
    _, case = _case(tmp_path, "aitm")
    html = render(case)
    assert "People to warn" in html and "ask external recipients to hold any payment change" in html
    rows = list(csv.DictReader(io.StringIO(exports.notify_csv(case))))
    assert {r["who"] for r in rows} == {"external"} and all(r["subjects"] for r in rows)
    out = tmp_path / "out"
    out.mkdir()
    assert "notify.csv" in exports.write_all(case, out)


def test_without_a_trace_the_report_says_how_to_get_one(tmp_path):
    _, case = _case(tmp_path, "aitm", trace=False)
    assert not case["notify"]["trace_present"] and case["notify"]["messages"]
    assert "Add a message trace export" in render(case)
    check = next(c for c in case["coverage"]["checks"] if c["check"] == "Message trace")
    assert check["status"] == "warn"


def test_trace_is_optional_for_missing_sources(tmp_path):
    generate("clean", 1, tmp_path / "x")
    assert "message_trace" not in ingest(tmp_path / "x" / "evidence").summary()["missing_sources"]
