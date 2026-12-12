"""What did the attacker read: MailItemsAccessed Bind, Sync and throttling."""

import csv
import io
import json
from datetime import datetime, timezone

from casezero import exposure, exports
from casezero.model import Event, Provenance, Source
from casezero.parsers.ual import parse
from casezero.report import render
from casezero.synth import generate
from casezero.triage import TriageInput, run


def _case(tmp_path, scenario="aitm", seed=3):
    truth = generate(scenario, seed, tmp_path / "incident")
    case = run(TriageInput(tmp_path / "incident" / "evidence", ip_context=tmp_path / "incident" / "ground_truth.json"))
    return truth, json.loads(json.dumps(case))


def _attacker_read_ids(tmp_path, truth):
    records = json.loads((tmp_path / "incident" / "evidence" / "UnifiedAuditLog" / "UAL.json").read_text(encoding="utf-8"))
    bad = set(truth["malicious_record_ids"]["ual"])
    return {item["InternetMessageId"] for r in records if r["Id"] in bad and r["Operation"] == "MailItemsAccessed"
            for folder in r["Folders"] for item in folder["FolderItems"]}


def test_aitm_reading_list_is_exact(tmp_path):
    truth, case = _case(tmp_path)
    account = next(a for a in case["accounts"] if a["user"] == truth["victim"])
    read = account["answers"]["read"]
    assert {m["id"] for m in read["messages"]} == _attacker_read_ids(tmp_path, truth)
    assert read["message_folders"] == {"\\Inbox": 18}
    assert read["answer"].startswith("18 message(s) opened individually, from \\Inbox (18)")
    assert not read["throttled"] and read["folders_synced"] == []


def test_exposure_csv_and_report(tmp_path):
    truth, case = _case(tmp_path)
    rows = list(csv.DictReader(io.StringIO(exposure.exposure_csv(case))))
    assert len(rows) == 18 and {r["account"] for r in rows} == {truth["victim"]}
    assert all(r["access"] == "message opened" and r["internet_message_id"] for r in rows)
    out = tmp_path / "out"
    out.mkdir()
    assert "exposure.csv" in exports.write_all(case, out)
    html = render(case)
    assert "What did they read?" in html and "What they read (18)" in html and "Mail exposed" in html


def test_benign_reads_are_not_attributed(tmp_path):
    _, case = _case(tmp_path, "clean", 3)
    assert all(not a["answers"].get("read", {}).get("messages") for a in case["accounts"])


def _event(access, folders, throttled=False, minute=0):
    record = {
        "CreationTime": f"2026-11-11T02:{minute:02d}:00", "Id": f"id-{access}-{minute}", "Operation": "MailItemsAccessed",
        "RecordType": 50, "UserId": "a@x.example", "ClientIP": "198.18.0.9", "Workload": "Exchange",
        "OperationProperties": [{"Name": "MailAccessType", "Value": access},
                                {"Name": "IsThrottled", "Value": "True" if throttled else "False"}],
        "Folders": folders,
    }
    event = parse(record, Provenance(file="UAL.json", locator=f"index:{minute}", record_sha256=f"{minute:064d}"))
    assert isinstance(event, Event)
    return event


def test_sync_means_the_whole_folder_and_throttling_is_called_out():
    events = [
        _event("Sync", [{"Path": "\\Inbox"}, {"Path": "\\Sent Items"}], minute=1),
        _event("Bind", [{"Path": "\\Finance", "FolderItems": [{"InternetMessageId": "<a@x>", "SizeInBytes": 900},
                                                              {"InternetMessageId": "<b@x>"}, {}]}], minute=2),
        _event("Bind", [{"Path": "\\Finance", "FolderItems": [{"InternetMessageId": "<a@x>"}]}], throttled=True, minute=3),
    ]
    read = exposure.analyze(events)
    assert [f["folder"] for f in read["folders_synced"]] == ["\\Inbox", "\\Sent Items"]
    assert [m["id"] for m in read["messages"]] == ["<a@x>", "<b@x>"]
    assert read["messages"][0]["size"] == 900 and read["unnamed"] == 1 and read["throttled"]
    assert "downloaded whole" in read["answer"] and "throttled" in read["answer"] and "1 more without a message ID" in read["answer"]


def test_large_folder_lists_survive_the_detail_cap():
    items = [{"InternetMessageId": f"<{n}@x.example>", "SizeInBytes": 1000} for n in range(3000)]
    event = _event("Bind", [{"Path": "\\Inbox", "FolderItems": items}])
    assert event.details["mail_items_total"] == 3000 and len(event.details["mail_items"]) == 3000
    assert "folders" not in event.details
    assert len(exposure.analyze([event])["messages"]) == 3000


def test_no_reads_says_so():
    assert exposure.analyze([])["answer"] == "No MailItemsAccessed records attributed to the attacker."
