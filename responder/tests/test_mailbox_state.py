import csv
import json

import pytest

from casezero.ingest import ingest
from casezero.model import Source
from casezero.parsers import mailbox_state
from casezero.synth import generate
from casezero.triage import analyze, load_overrides
from casezero.verify import verify

DOMAIN = "northwind-dental.example"


def _csv(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def _case(root, overrides=None):
    return analyze(ingest(root), overrides=load_overrides(overrides) if overrides else None)


@pytest.mark.parametrize("record, expected", [
    ({"MailboxOwnerId": "Avery Chen", "Name": "x", "ForwardTo": '"AP" [SMTP:ap@evil.example]', "MoveToFolder": "", "RedirectTo": ""},
     {"forward_to": ["ap@evil.example"]}),
    ({"UserName": "avery.chen@northwind-dental.example", "RuleName": "..", "Enabled": "True", "MoveToFolder": "RSS Feeds",
      "ForwardTo": "", "RedirectTo": "", "CopyToFolder": "",
      "Description": "If the message:\r\n\tincludes 'invoice' or 'wire' in the subject or body\r\nTake the following actions:\r\n\tmark the message as read\r\n\tdelete the message"},
     {"rule_name": "..", "delete": True, "mark_as_read": True, "move_to_folder": "RSS Feeds"}),
    ({"UserPrincipalName": "avery.chen@northwind-dental.example", "RuleName": "a", "RuleId": "r1", "Enabled": "True",
      "RedirectTo": "x@evil.example; y@evil.example", "SubjectContains": "payment"},
     {"redirect_to": ["x@evil.example", "y@evil.example"], "words": "payment"}),
    ({"id": "r2", "displayName": "b", "isEnabled": False, "userPrincipalName": "Avery.Chen@northwind-dental.example",
      "conditions": {"subjectContains": ["bank"]}, "actions": {"delete": True}},
     {"enabled": False, "delete": True, "words": "bank"}),
])
def test_rule_shapes_normalize(record, expected):
    from casezero.model import Provenance

    assert mailbox_state.matches(record)
    event = mailbox_state.parse(record, Provenance("f.csv", "line:2", "0" * 64))
    assert not isinstance(event, str)
    assert event.source is Source.MAILBOX_STATE and event.details["kind"] == "inbox_rule"
    for key, value in expected.items():
        assert event.details.get(key) == value, key


def test_display_name_owner_is_kept_lowercase():
    from casezero.model import Provenance

    event = mailbox_state.parse({"MailboxOwnerId": "Avery Chen", "Name": "x", "MoveToFolder": "Archive"},
                                Provenance("f.csv", "line:2", "0" * 64))
    assert event.user == "avery chen"


def test_dormant_rule_is_found_and_dated_to_the_end_of_the_logs(tmp_path):
    truth = generate("dormant_rule", 11, tmp_path)
    case = _case(tmp_path / "evidence", tmp_path / "ground_truth.json")
    assert case["scope"]["by_source"]["mailbox_state"] == truth["counts"]["mailbox_state"]
    finding = next(f for f in case["findings"] if f["detection"] == "mailbox.rule_in_place")
    assert finding["user"] == truth["victim"] and finding["severity"] == "high"
    assert "older than the evidence" in finding["summary"]
    assert finding["timestamp"] == case["scope"]["last_event"]
    account = next(a for a in case["accounts"] if a["user"] == truth["victim"])
    assert account["verdict"] == "likely"
    assert account["answers"]["still_active"]["answer"].startswith("Yes.")
    assert any(step["step"].startswith("Remove inbox rule") for step in account["remediation"])
    assert [a["user"] for a in case["accounts"] if a["verdict"] != "no_evidence"] == [truth["victim"]]


@pytest.mark.parametrize("scenario", ["clean", "aitm", "mfa_fatigue"])
def test_snapshot_never_adds_noise(tmp_path, scenario):
    """Everyday rules stay quiet, and a rule already in the logs is only confirmed as still active (low)."""
    generate(scenario, 2, tmp_path / "plain")
    generate(scenario, 2, tmp_path / "snap", snapshot=True)
    plain = _case(tmp_path / "plain" / "evidence", tmp_path / "plain" / "ground_truth.json")
    snap = _case(tmp_path / "snap" / "evidence", tmp_path / "snap" / "ground_truth.json")
    assert {a["user"]: a["verdict"] for a in plain["accounts"]} == {a["user"]: a["verdict"] for a in snap["accounts"]}
    state = [f for f in snap["findings"] if f["detection"] in ("mailbox.rule_in_place", "mailbox.forwarding_in_place")]
    assert all(f["severity"] == "low" and f["facts"]["in_logs"] for f in state)
    if scenario == "aitm":
        assert len(state) == 1  # the attacker's rule, still there
    if scenario == "mfa_fatigue":
        assert any(f["detection"] == "mailbox.forwarding_in_place" for f in state)


def test_forwarding_set_before_the_logs_is_high(tmp_path):
    generate("clean", 4, tmp_path)
    _csv(tmp_path / "evidence" / "Config" / "Mailboxes.csv", [
        {"UserPrincipalName": f"jordan.patel@{DOMAIN}", "PrimarySmtpAddress": f"jordan.patel@{DOMAIN}",
         "ForwardingSmtpAddress": "smtp:copies@outside.example", "ForwardingAddress": "", "DeliverToMailboxAndForward": "True"},
        {"UserPrincipalName": f"sam.okafor@{DOMAIN}", "PrimarySmtpAddress": f"sam.okafor@{DOMAIN}",
         "ForwardingSmtpAddress": f"smtp:riley.martin@{DOMAIN}", "ForwardingAddress": "", "DeliverToMailboxAndForward": "False"},
    ])
    case = _case(tmp_path / "evidence")
    found = [f for f in case["findings"] if f["detection"] == "mailbox.forwarding_in_place"]
    assert len(found) == 1 and found[0]["severity"] == "high" and found[0]["user"] == f"jordan.patel@{DOMAIN}"
    assert "copies@outside.example" in found[0]["summary"] and "keeping a copy" in found[0]["summary"]


def test_verify_reads_the_new_configuration(tmp_path):
    truth = generate("dormant_rule", 6, tmp_path / "before")
    case = _case(tmp_path / "before" / "evidence", tmp_path / "before" / "ground_truth.json")
    plant = truth["attack"]["planted_rules"][0]
    after = tmp_path / "after"
    rules = list(csv.DictReader((tmp_path / "before" / "evidence" / "MailboxConfiguration" / "InboxRules.csv").open(encoding="utf-8-sig")))

    _csv(after / "InboxRules.csv", rules)
    result = verify(case, after)
    check = next(c for c in result["checks"] if c["check"].startswith("Removed: inbox rule"))
    assert check["status"] == "fail" and "Still configured" in check["detail"]

    _csv(after / "InboxRules.csv", [r for r in rules if r["Name"] != plant["Name"]])
    result = verify(case, after)
    check = next(c for c in result["checks"] if c["check"].startswith("Removed: inbox rule"))
    assert check["status"] == "pass"


def test_coverage_names_the_configuration(tmp_path):
    generate("clean", 1, tmp_path / "a")
    generate("clean", 1, tmp_path / "b", snapshot=True)
    without = {c["check"]: c for c in _case(tmp_path / "a" / "evidence")["coverage"]["checks"]}
    with_it = {c["check"]: c for c in _case(tmp_path / "b" / "evidence")["coverage"]["checks"]}
    assert without["Mailbox configuration"]["status"] == "warn"
    assert with_it["Mailbox configuration"]["status"] == "ok"
    assert json.dumps(with_it)  # serializable
