"""Inputs the fuzzer found that used to crash Case Zero, kept so they never crash it again."""

import importlib.util
import sqlite3
from pathlib import Path

from casezero.ingest import ingest
from casezero.report import render
from casezero.synth.web import _chromium
from casezero.triage import analyze

from test_click import USER, _rows

FUZZ = Path(__file__).resolve().parents[1] / "tools" / "fuzz.py"


def test_history_with_bytes_that_are_not_utf8_is_read_or_refused_cleanly(tmp_path):
    folder = tmp_path / "Browser" / USER
    folder.mkdir(parents=True)
    _chromium(folder / "History", _rows(), 0)
    db = sqlite3.connect(folder / "History")
    db.execute("UPDATE urls SET title = CAST(x'b7ff41' AS TEXT)")
    db.commit()
    db.close()
    result = ingest(tmp_path)
    titles = [e.details.get("title") for e in result.events]
    assert any(title and "�" in title for title in titles)


def test_account_without_a_name_renders(tmp_path):
    from casezero.synth import generate
    from casezero.triage import load_overrides

    generate("aitm", 3, tmp_path)
    case = analyze(ingest(tmp_path / "evidence"), overrides=load_overrides(tmp_path / "ground_truth.json"))
    affected = next(a for a in case["accounts"] if a["verdict"] == "confirmed")
    affected["user"] = None
    assert "(account not named in the logs)" in render(case)


def test_fuzzer_runs_clean(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("case_zero_fuzz", FUZZ)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "SCENARIOS", ("aitm", "okta_push"))
    assert module.main(["--iterations", "15", "--seed", "11", "--crashes", str(tmp_path / "crashes")]) == 0


def test_google_records_with_a_list_where_a_name_belongs_are_refused_cleanly(tmp_path):
    import json

    folder = tmp_path / "google"
    folder.mkdir()
    records = [
        {"id": {"time": "2026-03-02T10:00:00Z", "applicationName": ["login"]}, "events": [{"name": "login_success"}]},
        {"id.time": "2026-03-02T10:00:00Z", "actor.email": "a@contoso.com", "name": ["login_success"]},
        {"id.time": "2026-03-02T10:00:00Z", "actor.email": "a@contoso.com", "name": "login_success",
         "id.applicationName": {"x": 1}},
    ]
    (folder / "activities.json").write_text(json.dumps(records), encoding="utf-8")
    result = ingest(tmp_path)
    assert not any(e.source.value.startswith("google") for e in result.events)


def test_nested_fields_that_are_not_objects_are_read_as_empty(tmp_path):
    # The fuzzer found a Send record whose Item was a string, which crashed the unfamiliar-send detection.
    import json

    from casezero.synth import generate

    generate("vendor_fraud", 3, tmp_path)
    path = tmp_path / "evidence" / "UnifiedAuditLog" / "UAL.json"
    records = json.loads(path.read_text(encoding="utf-8"))
    sends = [r for r in records if r.get("Operation") == "Send"]
    # Two sends from an address the user has never used, so the detection reads their subjects.
    sends[-1].update(Item="Urgent: new bank details", ClientIP="203.0.113.250")
    sends[-2].update(Item=["a list", 1], ClientIP="203.0.113.251")
    path.write_text(json.dumps(records), encoding="utf-8")
    case = analyze(ingest(tmp_path / "evidence"))
    assert case["accounts"] and render(case)


def test_a_last_record_with_no_user_is_not_a_crash_or_a_fix() -> None:
    """Seed 264: the attacker's last record had lost its user. Someone else's reset must not count as this account's."""
    from datetime import datetime, timedelta, timezone

    from casezero.model import Event, Provenance, Source
    from casezero.triage import _still_active

    start = datetime(2026, 11, 12, 14, tzinfo=timezone.utc)

    def event(minutes, operation, user):
        where = Provenance("x.json", f"index:{minutes}", f"{minutes:064d}")
        return Event(start + timedelta(minutes=minutes), next(iter(Source)), operation, user, None, None, None, True, None, where)

    sent, other = event(0, "Send", None), event(5, "Reset user password", None)
    fixed = event(9, "Reset user password", "quinn@x.example")
    end = start + timedelta(hours=5)
    assert "Assume yes" in _still_active("quinn@x.example", [sent], [], [sent, other], end, "compromised")["answer"]
    assert "Remediation seen" in _still_active("quinn@x.example", [sent], [], [sent, other, fixed], end, "compromised")["answer"]


def test_an_impossibly_large_number_does_not_stop_the_case(tmp_path) -> None:
    """Seed 254: JSON allows 1e999, which Python reads as infinity and can't turn into a whole number."""
    import json

    from casezero.synth import generate

    generate("aitm", 1, tmp_path)
    log = next(p for p in (tmp_path / "evidence").rglob("SignInLogs.json"))
    before = len(ingest(tmp_path / "evidence").events)
    data = json.loads(log.read_text(encoding="utf-8"))
    (data if isinstance(data, list) else data["value"])[0]["status"]["errorCode"] = float("inf")
    log.write_text(json.dumps(data).replace("Infinity", "1e999"), encoding="utf-8")
    assert len(ingest(tmp_path / "evidence").events) == before
