import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from casezero.ingest import ingest
from casezero.model import Source, clean_ip, parse_timestamp
from casezero.synth import SCENARIOS, generate


@pytest.fixture(scope="module", params=SCENARIOS)
def scenario(request, tmp_path_factory):
    out = tmp_path_factory.mktemp(request.param)
    truth = generate(request.param, seed=7, out=out)
    return truth, ingest(out / "evidence")


def test_every_generated_record_is_ingested(scenario):
    truth, result = scenario
    summary = result.summary()
    assert summary["events"] == sum(truth["counts"].values())
    assert summary["rejected_records"] == 0
    assert summary["unrecognized_records"] == 0
    assert result.issues == []


def test_ground_truth_records_are_traceable(scenario):
    truth, result = scenario
    ids = {(event.source.value, event.provenance.record_id) for event in result.events}
    for label in ("malicious_record_ids", "benign_control_record_ids"):
        for source, record_ids in truth[label].items():
            for record_id in record_ids:
                assert (source, record_id) in ids, f"{label} {source} {record_id} missing"


def test_events_are_time_ordered_and_utc(scenario):
    _, result = scenario
    stamps = [event.timestamp for event in result.events]
    assert stamps == sorted(stamps)
    assert all(stamp.tzinfo == timezone.utc for stamp in stamps)


def test_provenance_points_back_at_the_raw_record(tmp_path):
    generate("aitm", seed=3, out=tmp_path)
    result = ingest(tmp_path / "evidence")
    event = next(e for e in result.events if e.source is Source.ENTRA_SIGNIN)
    raw = json.loads((tmp_path / "evidence" / event.provenance.file).read_text())
    index = int(event.provenance.locator.split(":")[1])
    assert raw[index]["id"] == event.provenance.record_id
    assert event.provenance.file == "SignInLogs/SignInLogs.json"
    file_hashes = {report.path: report.sha256 for report in result.files}
    assert len(file_hashes[event.provenance.file]) == 64


def test_generator_is_deterministic(tmp_path):
    generate("mfa_fatigue", seed=11, out=tmp_path / "a")
    generate("mfa_fatigue", seed=11, out=tmp_path / "b")
    generate("mfa_fatigue", seed=12, out=tmp_path / "c")
    for name in ("evidence/SignInLogs/SignInLogs.json", "evidence/UnifiedAuditLog/UAL.json", "ground_truth.json"):
        assert (tmp_path / "a" / name).read_bytes() == (tmp_path / "b" / name).read_bytes()
    assert (tmp_path / "a" / "ground_truth.json").read_bytes() != (tmp_path / "c" / "ground_truth.json").read_bytes()


def test_purview_csv_and_extractor_json_normalize_identically(tmp_path):
    generate("aitm", seed=5, out=tmp_path / "json")
    generate("aitm", seed=5, out=tmp_path / "csv", ual_format="csv")
    from_json = [e for e in ingest(tmp_path / "json" / "evidence").events if e.source is Source.UNIFIED_AUDIT_LOG]
    from_csv = [e for e in ingest(tmp_path / "csv" / "evidence").events if e.source is Source.UNIFIED_AUDIT_LOG]
    assert len(from_json) == len(from_csv) > 0

    def key(event):
        return (event.timestamp, event.operation, event.user, event.ip, event.provenance.record_id, event.success)

    assert sorted(map(key, from_json)) == sorted(map(key, from_csv))
    assert all(event.provenance.locator.startswith("line:") for event in from_csv)


def test_overlapping_exports_are_deduplicated(tmp_path):
    generate("clean", seed=2, out=tmp_path)
    evidence = tmp_path / "evidence"
    (evidence / "SignInLogs" / "SignInLogs-copy.json").write_bytes((evidence / "SignInLogs" / "SignInLogs.json").read_bytes())
    result = ingest(evidence)
    signins = [e for e in result.events if e.source is Source.ENTRA_SIGNIN]
    assert result.summary()["duplicates_removed"] == len(signins)


def test_bad_records_are_reported_not_fatal(tmp_path):
    good = {"CreationTime": "2026-11-03T10:00:00", "Id": "a", "Operation": "Send", "RecordType": 2, "UserId": "X@Y.example"}
    bad_time = {**good, "Id": "b", "CreationTime": "yesterday"}
    lines = [json.dumps(good), "{not json", json.dumps(bad_time), json.dumps({"hello": "world"}), "[1]"]
    (tmp_path / "ual.ndjson").write_text("\n".join(lines) + "\n", encoding="utf-8")
    result = ingest(tmp_path)
    assert len(result.events) == 1
    assert result.events[0].user == "x@y.example"
    reasons = {(issue.locator, issue.reason.split(":")[0]) for issue in result.issues}
    assert ("line:2", "invalid JSON") in reasons
    assert ("line:3", "no parseable CreationTime") in reasons
    assert ("line:5", "record is not a JSON object") in reasons
    assert result.files[0].unrecognized == 1


def test_symlinks_and_unknown_extensions_are_ignored(tmp_path):
    outside = tmp_path / "outside.json"
    outside.write_text("[]", encoding="utf-8")
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "link.json").symlink_to(outside)
    (evidence / "notes.txt").write_text("not a log", encoding="utf-8")
    assert ingest(evidence).files == []


def test_portal_signin_csv(tmp_path):
    header = [
        "Date (UTC)", "Request ID", "User agent", "Correlation ID", "User ID", "User", "Username", "Application",
        "Application ID", "IP address", "Location", "Status", "Sign-in error code", "Failure reason", "Client app",
        "Authentication requirement", "Autonomous system  number",
    ]
    row = [
        "11/12/2026 2:13:00 AM", "req-1", "axios/1.7.7", "corr-1", "uid-1", "Avery Chen", "Avery.Chen@Contoso.example",
        "OfficeHome", "4765445b-32c6-49b0-83e6-1d93765276ca", "192.0.2.10", "Amsterdam, Noord-Holland, NL", "Success",
        "0", "", "Browser", "Multifactor authentication", "64510",
    ]
    import csv

    with (tmp_path / "InteractiveSignIns.csv").open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(header)
        writer.writerow(row)
    (event,) = ingest(tmp_path).events
    assert event.source is Source.ENTRA_SIGNIN
    assert event.timestamp == datetime(2026, 11, 12, 2, 13, tzinfo=timezone.utc)
    assert event.user == "avery.chen@contoso.example"
    assert event.country == "NL"
    assert event.success is True
    assert event.details["asn"] == "64510"
    assert event.provenance.record_id == "req-1"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2026-11-12T02:13:00.1234567Z", datetime(2026, 11, 12, 2, 13, 0, 123456, tzinfo=timezone.utc)),
        ("2026-11-12T02:13:00", datetime(2026, 11, 12, 2, 13, tzinfo=timezone.utc)),
        ("2026-11-12T04:13:00+02:00", datetime(2026, 11, 12, 2, 13, tzinfo=timezone.utc)),
        ("garbage", None),
        ("", None),
    ],
)
def test_parse_timestamp(value, expected):
    assert parse_timestamp(value) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [("203.0.113.5:443", "203.0.113.5"), ("[2001:db8::1]:443", "2001:db8::1"), ("2001:db8::1", "2001:db8::1"), ("", None)],
)
def test_clean_ip(value, expected):
    assert clean_ip(value) == expected


def test_cli_ingest_writes_ndjson(tmp_path, capsys):
    from casezero.cli import main

    generate("oauth_consent", seed=1, out=tmp_path)
    out = tmp_path / "events.ndjson"
    assert main(["ingest", str(tmp_path / "evidence"), "--out", str(out), "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    lines = out.read_text(encoding="utf-8").splitlines()
    assert len(lines) == report["summary"]["events"]
    first = json.loads(lines[0])
    assert first["event_id"].startswith(first["source"] + ":")
    assert Path(first["provenance"]["file"]).suffix == ".json"
