"""Stolen sessions followed by their IDs, and the late-2026 campaigns."""

import base64
import uuid

import pytest

from casezero.detections import PACK_FILES
from casezero.model import Provenance, Source, token_key
from casezero.parsers import entra_signin, graph_activity, ual
from casezero.report import render
from casezero.synth import generate
from casezero.triage import TriageInput, run

PROV = Provenance(file="x.json", locator="1", record_sha256="0" * 64)


@pytest.fixture(scope="module")
def cases(tmp_path_factory):
    made = {}

    def get(scenario):
        if scenario not in made:
            out = tmp_path_factory.mktemp(scenario)
            truth = generate(scenario, 3, out, message_trace=True)
            made[scenario] = truth, run(TriageInput(out / "evidence", ip_context=out / "ground_truth.json"))
        return made[scenario]

    return get


def _find(case, detection):
    return [f for f in case["findings"] if f["detection"] == detection]


def _account(case, user):
    return next(a for a in case["accounts"] if a["user"] == user)


# ------------------------------------------------------------------ identifiers, in the shapes Microsoft writes


def test_session_and_token_are_read_from_app_access_context():
    event = ual.parse({"CreationTime": "2026-11-10T10:00:00", "Operation": "MailItemsAccessed", "RecordType": 50, "UserId": "a@contoso.com",
                       "AppAccessContext": {"AADSessionId": "s-1", "UniqueTokenId": "abcDEF123_-xyz789012AA", "IssuedAtTime": "x"}}, PROV)
    assert event.details["session_id"] == "s-1" and event.details["token_id"] == "abcDEF123_-xyz789012AA"


def test_a_context_that_is_not_an_object_is_ignored():
    event = ual.parse({"CreationTime": "2026-11-10T10:00:00", "Operation": "Send", "RecordType": 2, "UserId": "a@contoso.com",
                       "AppAccessContext": "junk", "SessionId": "s-2"}, PROV)
    assert event.details["session_id"] == "s-2" and "token_id" not in event.details


def test_one_token_has_one_spelling():
    guid = uuid.UUID("7c1f4f0e-2b6a-4a57-9d3e-0a1b2c3d4e5f")
    short = base64.urlsafe_b64encode(guid.bytes_le).decode().rstrip("=")
    assert token_key(str(guid)) == token_key(base64.b64encode(str(guid).encode()).decode()) == token_key(short + "==") == short
    assert token_key("not-a-guid") == "not-a-guid" and token_key("") is None and token_key("A" * 48) == "A" * 48


def test_sign_ins_without_a_session_id_still_use_the_token_id():
    record = {"createdDateTime": "2026-03-01T10:00:00Z", "userPrincipalName": "a@contoso.com", "uniqueTokenIdentifier": "tok"}
    old = entra_signin.parse(record, PROV)
    assert old.details["session_id"] == "tok" and "token_id" not in old.details
    new = entra_signin.parse({**record, "sessionId": "s-1"}, PROV)
    assert new.details["session_id"] == "s-1" and new.details["token_id"] == "tok"


@pytest.mark.parametrize("wrap", [False, True])
def test_graph_activity_reads_both_export_shapes(wrap):
    row = {"TimeGenerated": "2026-11-10T10:00:00Z", "RequestUri": "https://graph.microsoft.com/v1.0/users/Bo@contoso.com/messages/AAMk"
           + "x" * 60 + "?$select=subject", "RequestMethod": "GET", "ResponseStatusCode": "200", "IPAddress": "192.0.2.5", "UserId": "OID-1",
           "SessionId": "s", "SignInActivityId": "t", "RequestId": "r"}
    record = {"time": row["TimeGenerated"], "category": "MicrosoftGraphActivityLogs",
              "properties": {k[0].lower() + k[1:]: v for k, v in row.items()}} if wrap else row
    assert graph_activity.matches(record)
    event = graph_activity.parse(record, PROV)
    assert event.source is Source.GRAPH_ACTIVITY and event.success and event.user == "oid-1" and event.ip == "192.0.2.5"
    assert event.details["area"] == "mail read" and event.details["mailbox"] == "bo@contoso.com"
    assert event.details["path"] == "/users/Bo@contoso.com/messages/{id}"


@pytest.mark.parametrize("bad", [{"RequestUri": "https://x/v1.0/me", "RequestMethod": "GET"},
                                 {"RequestUri": "", "RequestMethod": "GET", "TimeGenerated": "2026-11-10T10:00:00Z"},
                                 {"RequestUri": "https://[bad", "RequestMethod": "GET", "TimeGenerated": "2026-11-10T10:00:00Z"}])
def test_broken_graph_rows_are_refused_with_a_reason(bad):
    assert isinstance(graph_activity.parse(bad, PROV), str)


@pytest.mark.parametrize("path,area", [("/me/sendMail", "mail sent"), ("/me/mailFolders/inbox/messageRules", "mail rules"),
                                       ("/me/drive/root/children", "files"), ("/groups", "directory"), ("/me/calendar", "other")])
def test_graph_areas(path, area):
    assert graph_activity.area(path) == area


# ------------------------------------------------------------------ one stolen session


def test_actions_without_an_address_are_tied_to_the_thief(cases):
    truth, case = cases("session_theft")
    account = _account(case, truth["victim"])
    assert account["verdict"] == "confirmed" and account["attacker_ips"] == sorted(truth["attack"]["attacker_ips"])
    session = account["session"]
    assert session["sessions"] == [truth["attack"]["stolen_session"]] and session["shared_with_user"]
    assert session["found_by_link_only"] == len(truth["attack"]["no_address_record_ids"])
    assert account["answers"]["touched"]["mail_reads"] == 16 and account["answers"]["touched"]["emails_sent"] == 2
    assert "Stolen session cookie" in account["answers"]["mfa_bypass"]["answer"]


def test_the_users_own_work_in_the_shared_session_is_not_blamed_on_the_thief(cases):
    truth, case = cases("session_theft")
    bad = {i for ids in truth["malicious_record_ids"].values() for i in ids}
    cited = {i for s in _account(case, truth["victim"])["session"]["steps"] for i in s["evidence"]}
    assert cited and {case["evidence"][i]["provenance"]["record_id"] for i in cited if i in case["evidence"]} <= bad


def test_a_session_that_follows_its_laptop_is_not_serious(cases):
    truth, case = cases("session_theft")
    assert {f["user"] for f in _find(case, "signin.session_moved") if f["severity"] != "low"} == {truth["victim"]}


def test_report_shows_the_session_end_to_end(cases):
    _, case = cases("session_theft")
    page = render(case)
    assert "One stolen session, end to end" in page and "a search by IP address would have missed them" in page
    assert _find(case, "graph.mail_harvest") and _find(case, "graph.directory_recon")


# ------------------------------------------------------------------ campaigns


def test_payroll_diversion(cases):
    truth, case = cases("payroll_diversion")
    assert _account(case, truth["victim"])["verdict"] == "confirmed"
    for detection in ("mail.payroll_change", "copilot.recon", "mail.cover_up"):
        found = _find(case, detection)
        assert len(found) == 1 and found[0]["severity"] == "high" and found[0]["user"] == truth["victim"], detection
    rule = _find(case, "mailbox.suspicious_inbox_rule")[0]
    assert any("payroll system" in s for s in rule["facts"]["signals"])
    assert "Direct deposit form.pdf" in _find(case, "copilot.recon")[0]["facts"]["opened"]


def test_mass_phishing_and_its_cover_up(cases):
    truth, case = cases("mass_phish")
    sent = _find(case, "mail.mass_send")
    assert len(sent) == 1 and sent[0]["user"] == truth["victim"] and sent[0]["facts"]["messages"] >= 38
    cover = _find(case, "mail.cover_up")[0]["facts"]
    assert cover["bounces"] == 7 and cover["answers"] >= 10
    assert any("every message" in s for s in _find(case, "mailbox.suspicious_inbox_rule")[0]["facts"]["signals"])


def test_a_leaked_app_secret_is_the_apps_compromise_and_nobody_elses(cases):
    truth, case = cases("app_secret")
    assert [(a["user"], a["verdict"]) for a in case["accounts"] if a["verdict"] != "no_evidence"] == [("app:Example Backup Connector", "confirmed")]
    assert _find(case, "app.mailbox_sweep")[0]["facts"]["mailboxes"] == truth["attack"]["mailboxes"]
    account = case["accounts"][0]
    assert "MFA never applies" in account["answers"]["mfa_bypass"]["answer"]
    assert any("secrets" in step["step"] for step in account["remediation"])
    page = render(case)
    assert "Is someone else using this application" in page


def test_direct_send_is_listed_without_accusing_an_account(cases):
    truth, case = cases("direct_send")
    assert case["verdict"] == "no_evidence"
    found = _find(case, "mail.direct_send_spoof")
    assert len(found) == 1 and found[0]["facts"]["recipients"] == truth["attack"]["direct_send"]["targets"]
    assert found[0]["facts"]["self_addressed"] == 5 and "RejectDirectSend" in render(case)


def test_the_new_checks_count_toward_the_pack_hash():
    assert "campaign.py" in PACK_FILES
