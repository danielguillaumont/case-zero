"""Google Workspace: Reports API and GAM parsing, platform-aware triage, and the read-only collector."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from casezero.collect import CollectError
from casezero.collect_google import collect_google
from casezero.detections import unrunnable
from casezero.ingest import ingest
from casezero.model import Provenance, Source
from casezero.parsers import google
from casezero.synth import generate
from casezero.triage import TriageInput, run

PROV = Provenance(file="login.json", locator="index:0", record_sha256="ab" * 32)


def activity(app: str, name: str, params: list[dict], **extra) -> dict:
    return {"kind": "audit#activity", "id": {"time": "2026-11-10T09:15:00.000Z", "uniqueQualifier": "42",
                                             "applicationName": app, "customerId": "C0"},
            "actor": {"email": "Pat@Example.com", "callerType": "USER"}, "ipAddress": "192.0.2.10",
            "networkInfo": {"ipAsn": [64510], "regionCode": "NL"},
            "events": [{"type": "x", "name": name, "parameters": params}], **extra}


def test_login_success_becomes_a_sign_in_with_network() -> None:
    record = activity("login", "login_success", [{"name": "login_type", "value": "google_password"},
                                                {"name": "login_challenge_method", "multiValue": ["password", "passkey"]},
                                                {"name": "is_suspicious", "boolValue": False}])
    assert google.matches(record)
    [event] = google.parse(record, PROV)
    assert (event.source, event.operation, event.success) == (Source.GOOGLE_LOGIN, "SignIn", True)
    assert (event.user, event.ip, event.country, event.details["asn"]) == ("pat@example.com", "192.0.2.10", "NL", 64510)
    assert event.details["mfa_method"] == "password, passkey"
    assert event.provenance.record_id == "42"


def test_several_events_in_one_item_get_their_own_ids() -> None:
    record = activity("login", "login_failure", [])
    record["events"].append({"name": "login_challenge", "parameters": [{"name": "login_challenge_status", "value": "Challenge Passed"}]})
    first, second = google.parse(record, PROV)
    assert first.success is False and second.operation == "SignInChallenge" and second.details["challenge_passed"]
    assert first.event_id != second.event_id
    assert (first.provenance.record_id, second.provenance.record_id) == ("42:0", "42:1")


def test_account_warning_belongs_to_the_affected_user() -> None:
    record = activity("login", "user_signed_out_due_to_suspicious_session_cookie",
                      [{"name": "affected_email_address", "value": "victim@example.com"}])
    [event] = google.parse(record, PROV)
    assert event.operation == "GoogleAccountWarning" and event.user == "victim@example.com"


def test_forwarding_and_token_grants() -> None:
    [fwd] = google.parse(activity("user_accounts", "email_forwarding_out_of_domain",
                                  [{"name": "email_forwarding_destination_address", "value": "x@evil.example"}]), PROV)
    assert fwd.source is Source.GOOGLE_AUDIT and fwd.details["forward_to"] == "x@evil.example"
    [grant] = google.parse(activity("token", "authorize", [
        {"name": "app_name", "value": "Mail Sync"}, {"name": "client_id", "value": "123.apps.googleusercontent.com"},
        {"name": "scope", "multiValue": ["https://mail.google.com/", "openid"]}]), PROV)
    assert grant.operation == "token.authorize" and grant.application == "Mail Sync"
    assert grant.details["scopes"] == ["https://mail.google.com/", "openid"]


def test_gam_csv_rows_and_epoch_times() -> None:
    row = {"id.time": "1762766100", "actor.email": "pat@example.com", "ipAddress": "192.0.2.10", "name": "login_success",
           "id.applicationName": "login", "login_challenge_method": "password google_authenticator"}
    assert google.matches(row)
    [event] = google.parse(row, PROV)
    assert event.timestamp == datetime.fromtimestamp(1762766100, tz=timezone.utc)
    assert event.details["mfa_method"] == "password, google_authenticator"


def test_other_google_applications_are_left_unrecognized() -> None:
    assert not google.matches(activity("drive", "download", []))


@pytest.fixture(scope="module")
def aitm(tmp_path_factory) -> tuple[dict, dict, Path]:
    out = tmp_path_factory.mktemp("gws") / "case"
    truth = generate("gws_aitm", 7, out)
    return truth, run(TriageInput(out / "evidence", ip_context=out / "ground_truth.json")), out


def test_google_only_evidence_is_its_own_platform(aitm) -> None:
    _, _, out = aitm
    result = ingest(out / "evidence")
    summary = result.summary()
    assert summary["platforms"] == ["google"] and summary["missing_sources"] == []
    skipped = {s["detection"] for s in unrunnable(result.events)}
    assert not any(d.startswith(("mail.", "files.", "mailbox.", "identity.")) for d in skipped)


def test_aitm_victim_is_confirmed_with_google_remediation(aitm) -> None:
    truth, case, _ = aitm
    victim = next(a for a in case["accounts"] if a["user"] == truth["victim"])
    assert victim["verdict"] == "confirmed"
    detections = {f["detection"] for f in case["findings"] if f["user"] == truth["victim"] and f["severity"] == "high"}
    assert {"signin.unfamiliar_infrastructure", "google.forwarding_out_of_domain"} <= detections
    assert "Admin console" in victim["remediation"][0]["command"]
    assert not any("Mg" in step["command"] for step in victim["remediation"])
    assert [a["user"] for a in case["accounts"] if a["verdict"] in ("confirmed", "likely")] == [truth["victim"]]
    checks = {c["check"] for c in case["coverage"]["checks"]}
    assert "Google Workspace login audit" in checks and "Mailbox reads (MailItemsAccessed)" not in checks


def test_hunting_for_google_uses_the_reports_api(aitm) -> None:
    _, case, _ = aitm
    from casezero.hunt import queries

    found = queries(case)
    assert found and {q["platform"] for q in found} == {"Google Workspace"}
    assert any("actorIpAddress=192.0.2.10" in q["query"] for q in found)


def test_consent_phish_and_clean_tenant(tmp_path: Path) -> None:
    truth = generate("gws_oauth", 7, tmp_path / "oauth")
    case = run(TriageInput(tmp_path / "oauth" / "evidence", ip_context=tmp_path / "oauth" / "ground_truth.json"))
    victim = next(a for a in case["accounts"] if a["user"] == truth["victim"])
    assert victim["verdict"] == "confirmed"
    generate("gws_clean", 7, tmp_path / "clean")
    clean = run(TriageInput(tmp_path / "clean" / "evidence", ip_context=tmp_path / "clean" / "ground_truth.json"))
    assert not [a for a in clean["accounts"] if a["verdict"] in ("confirmed", "likely")]


def test_popular_gmail_app_is_low(tmp_path: Path) -> None:
    generate("gws_clean", 11, tmp_path / "c")
    case = run(TriageInput(tmp_path / "c" / "evidence", ip_context=tmp_path / "c" / "ground_truth.json"))
    grants = [f for f in case["findings"] if f["detection"] == "google.oauth_mail_grant"]
    assert grants and all(f["severity"] == "low" for f in grants)


class FakeReports:
    def __init__(self, status: int = 200) -> None:
        self.status, self.calls = status, []

    def __call__(self, method, url, headers, body):
        self.calls.append(url)
        assert headers["Authorization"] == "Bearer t0ken" and method == "GET"
        if self.status != 200:
            return self.status, {}, b"{}"
        app = url.split("/applications/")[1].split("?")[0]
        if "pageToken=p2" in url:
            return 200, {}, json.dumps({"items": [activity(app, "second", [])]}).encode()
        return 200, {}, json.dumps({"items": [activity(app, "first", [])], "nextPageToken": "p2"}).encode()


def test_collector_pages_every_application(tmp_path: Path) -> None:
    fake = FakeReports()
    manifest = collect_google(tmp_path, 30, "t0ken", fake, now=datetime(2026, 12, 1, tzinfo=timezone.utc))
    assert {k: v["records"] for k, v in manifest["sources"].items()} == {"login": 2, "user_accounts": 2, "token": 2, "admin": 2}
    assert "startTime=2026-11-01T00%3A00%3A00.000Z" in fake.calls[0]
    assert "t0ken" not in (tmp_path / "collection-google.json").read_text()
    assert len(json.loads((tmp_path / "evidence" / "GoogleWorkspace" / "login.json").read_text())) == 2


def test_collector_errors_are_plain(tmp_path: Path) -> None:
    with pytest.raises(CollectError, match="CASEZERO_GOOGLE_TOKEN"):
        collect_google(tmp_path, 30, "", FakeReports())
    with pytest.raises(CollectError, match="admin.reports.audit.readonly"):
        collect_google(tmp_path, 30, "t0ken", FakeReports(status=403))
