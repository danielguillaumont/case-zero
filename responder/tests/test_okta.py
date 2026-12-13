"""Okta System Log: parsing, push fatigue, federated triage and the read-only collector."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from casezero.collect import CollectError
from casezero.collect_okta import collect_okta
from casezero.model import Provenance, Source
from casezero.parsers import okta
from casezero.synth import generate
from casezero.triage import TriageInput, run

PROV = Provenance(file="SystemLog.json", locator="index:0", record_sha256="cd" * 32)


def log_event(event_type: str, result: str = "SUCCESS", **extra) -> dict:
    return {"uuid": "u-1", "published": "2026-11-10T09:15:00.000Z", "eventType": event_type,
            "actor": {"alternateId": "Pat@Example.com", "type": "User"},
            "client": {"ipAddress": "192.0.2.120", "userAgent": {"rawUserAgent": "Mozilla/5.0 Chrome/131"},
                       "geographicalContext": {"country": "Germany"}},
            "outcome": {"result": result}, "securityContext": {"asNumber": 64514, "isProxy": True},
            "debugContext": {"debugData": {"factor": "OKTA_VERIFY_PUSH", "risk": "{level=HIGH, reasons=Anomalous Device}"}},
            **extra}


def test_session_start_is_a_sign_in() -> None:
    record = log_event("user.session.start")
    assert okta.matches(record)
    event = okta.parse(record, PROV)
    assert (event.source, event.operation, event.success, event.user) == (Source.OKTA, "SignIn", True, "pat@example.com")
    assert (event.country, event.details["asn"], event.details["is_proxy"], event.details["risk_level"]) == ("DE", 64514, True, "HIGH")
    assert event.provenance.record_id == "u-1"


def test_denied_push_is_a_failure_and_flat_csv_parses() -> None:
    assert okta.parse(log_event("user.mfa.okta_verify.deny_push", "FAILURE"), PROV).operation == "MfaPushDenied"
    row = {"eventType": "user.session.start", "published": "2026-11-10T09:15:00Z", "actor.alternateId": "pat@example.com",
           "client.ipAddress": "203.0.113.9", "outcome.result": "FAILURE", "client.geographicalContext.country": "Atlantis"}
    assert okta.matches(row)
    event = okta.parse(row, PROV)
    assert event.success is False and event.ip == "203.0.113.9" and event.country is None


def test_unrelated_records_are_not_okta() -> None:
    assert not okta.matches({"eventType": "nodots", "published": "x", "actor": {}})
    assert not okta.matches({"Operation": "Send", "CreationTime": "x"})


@pytest.fixture(scope="module")
def push(tmp_path_factory) -> tuple[dict, dict]:
    out = tmp_path_factory.mktemp("okta") / "case"
    truth = generate("okta_push", 7, out)
    return truth, run(TriageInput(out / "evidence", ip_context=out / "ground_truth.json"))


def test_push_fatigue_confirms_the_federated_victim(push) -> None:
    truth, case = push
    victim = next(a for a in case["accounts"] if a["user"] == truth["victim"])
    assert victim["verdict"] == "confirmed"
    assert "Okta push fatigue" in victim["answers"]["mfa_bypass"]["answer"]
    fatigue = next(f for f in case["findings"] if f["detection"] == "okta.push_fatigue")
    assert 5 <= fatigue["facts"]["failed_prompts"] <= truth["attack"]["okta"]["denied_pushes"]
    assert victim["remediation"][0]["step"].startswith("Clear the user's Okta sessions")
    assert case["coverage"]["platforms"] == ["microsoft365", "okta"]
    assert [a["user"] for a in case["accounts"] if a["verdict"] in ("confirmed", "likely")] == [truth["victim"]]


def test_okta_hunting_calls(push) -> None:
    from casezero.hunt import queries

    _, case = push
    platforms = {q["platform"] for q in queries(case)}
    assert {"Okta", "Defender XDR"} <= platforms


def test_federated_clean_tenant(tmp_path: Path) -> None:
    generate("okta_clean", 3, tmp_path / "c")
    case = run(TriageInput(tmp_path / "c" / "evidence", ip_context=tmp_path / "c" / "ground_truth.json"))
    assert case["verdict"] == "no_evidence"


class FakeOkta:
    def __init__(self, status: int = 200, next_host: str = "https://acme.okta.com") -> None:
        self.status, self.next_host, self.calls = status, next_host, []

    def __call__(self, method, url, headers, body):
        self.calls.append(url)
        assert headers["Authorization"] == "SSWS t0k"
        if self.status != 200:
            return self.status, {}, b"[]"
        if "after=2" in url:
            return 200, {}, json.dumps([log_event("user.session.end")]).encode()
        link = f'<{self.next_host}/api/v1/logs?after=2>; rel="next"'
        return 200, {"link": link}, json.dumps([log_event("user.session.start")]).encode()


def test_collector_follows_next_links(tmp_path: Path) -> None:
    fake = FakeOkta()
    manifest = collect_okta(tmp_path, 30, "https://acme.okta.com/", "t0k", fake, now=datetime(2026, 12, 1, tzinfo=timezone.utc))
    assert manifest["sources"]["okta"]["records"] == 2 and len(fake.calls) == 2
    assert "since=2026-11-01" in fake.calls[0]
    assert "t0k" not in (tmp_path / "collection-okta.json").read_text()


def test_collector_refuses_bad_input(tmp_path: Path) -> None:
    with pytest.raises(CollectError, match="CASEZERO_OKTA_TOKEN"):
        collect_okta(tmp_path, 30, "https://acme.okta.com", "", FakeOkta())
    with pytest.raises(CollectError, match="org URL"):
        collect_okta(tmp_path, 30, "http://acme.okta.com", "t0k", FakeOkta())
    with pytest.raises(CollectError, match="somewhere else"):
        collect_okta(tmp_path, 30, "https://acme.okta.com", "t0k", FakeOkta(next_host="https://evil.example"))
    with pytest.raises(CollectError, match="Read-only Administrator"):
        collect_okta(tmp_path, 30, "https://acme.okta.com", "t0k", FakeOkta(status=401))
