"""v19: reporting clocks, the fact sheet, the ATT&CK layer and the post-incident review."""

import json
from datetime import date, datetime, timezone

import pytest

from casezero import attack, clocks, review
from casezero.cli import main
from casezero.clocks import Times, compute, parse_time, parse_zone, us_federal_holidays

UTC = timezone.utc
NOW = datetime(2026, 1, 1, tzinfo=UTC)
BARE = {"case_sha256": "x", "accounts": [], "findings": [], "verdict_text": "No compromise found"}


def _due(regime, times, report=0):
    result = compute(BARE, times, [regime], NOW)
    return result["regimes"][0]["deadlines"][report]["due"]


def t(text):
    return parse_time(text)


# Worked examples: (regime, times, report index, expected due in UTC)
EXAMPLES = [
    # GDPR: 72 calendar hours, weekends included.
    ("gdpr", Times(aware=t("2026-03-06T17:00Z")), 0, "2026-03-09T17:00:00Z"),
    # NIS2: 24 h early warning, 72 h notification, final one month after the notification.
    ("nis2", Times(aware=t("2026-01-29T10:00Z")), 0, "2026-01-30T10:00:00Z"),
    ("nis2", Times(aware=t("2026-01-29T10:00Z")), 1, "2026-02-01T10:00:00Z"),
    ("nis2", Times(aware=t("2026-01-29T10:00Z")), 2, "2026-03-01T10:00:00Z"),
    ("nis2", Times(aware=t("2026-01-28T10:00Z")), 2, "2026-02-28T10:00:00Z"),  # 31 Jan + 1 month clamps to 28 Feb
    # DORA: 4 h from classification, capped at 24 h from awareness.
    ("dora", Times(aware=t("2026-03-02T08:00Z")), 0, "2026-03-02T12:00:00Z"),
    ("dora", Times(aware=t("2026-03-02T08:00Z"), classified=t("2026-03-03T06:00Z")), 0, "2026-03-03T08:00:00Z"),
    # Classified after the first 24 hours: 4 h from classification.
    ("dora", Times(aware=t("2026-03-02T08:00Z"), classified=t("2026-03-04T09:00Z")), 0, "2026-03-04T13:00:00Z"),
    # Deadline on a Saturday: noon on Monday, in the entity's time zone.
    ("dora", Times(aware=t("2026-03-06T20:00Z"), classified=t("2026-03-06T22:00Z"), zone=parse_zone("+01:00")), 0,
     "2026-03-09T11:00:00Z"),
    # ... but not for a credit institution's initial notification.
    ("dora", Times(aware=t("2026-03-06T20:00Z"), classified=t("2026-03-06T22:00Z"), dora_strict=True), 0,
     "2026-03-07T02:00:00Z"),
    # A bank holiday counts like a weekend.
    ("dora", Times(aware=t("2026-04-06T07:00Z"), holidays=frozenset({date(2026, 4, 6)})), 0, "2026-04-07T12:00:00Z"),
    # SEC: four business days, 5:30 p.m. Eastern. Thursday + 4 = Wednesday (EST, UTC-5).
    ("sec", Times(aware=t("2026-01-01T00:00Z"), determined=t("2026-01-08T15:00Z")), 0, "2026-01-14T22:30:00Z"),
    # Over Thanksgiving: Wednesday 25 Nov 2026 + 4 business days skips Thursday 26 Nov and the weekend.
    ("sec", Times(aware=t("2026-11-01T00:00Z"), determined=t("2026-11-25T15:00Z")), 0, "2026-12-02T22:30:00Z"),
    # Summer time (EDT, UTC-4), and a determination at 11 p.m. Eastern is still that day.
    ("sec", Times(aware=t("2026-07-01T00:00Z"), determined=t("2026-07-07T03:00Z")), 0, "2026-07-10T21:30:00Z"),
    # Juneteenth observed on Friday 19 June 2026.
    ("sec", Times(aware=t("2026-06-01T00:00Z"), determined=t("2026-06-16T14:00Z")), 0, "2026-06-23T21:30:00Z"),
    # NYDFS: 72 hours from the determination; extortion 24 hours and 30 days.
    ("nydfs", Times(aware=t("2026-05-01T00:00Z"), determined=t("2026-05-02T09:00Z")), 0, "2026-05-05T09:00:00Z"),
    ("nydfs", Times(aware=t("2026-05-01T00:00Z"), determined=t("2026-05-02T09:00Z"), extortion_paid=t("2026-05-03T12:00Z")), 2,
     "2026-06-02T12:00:00Z"),
    # HIPAA: 60 calendar days.
    ("hipaa", Times(aware=t("2026-02-01T00:00Z")), 0, "2026-04-02T00:00:00Z"),
]


@pytest.mark.parametrize("regime,times,report,expected", EXAMPLES)
def test_worked_examples(regime, times, report, expected):
    assert _due(regime, times, report) == expected


def test_federal_holidays_2026():
    holidays = us_federal_holidays(2026)
    for day in ["2026-01-01", "2026-01-19", "2026-02-16", "2026-05-25", "2026-06-19", "2026-07-03", "2026-09-07",
                "2026-10-12", "2026-11-11", "2026-11-26", "2026-12-25"]:
        assert date.fromisoformat(day) in holidays
    assert date(2027, 12, 31) in us_federal_holidays(2027)  # New Year's Day 2028 is a Saturday


def test_sec_and_nydfs_wait_for_the_determination():
    result = compute(BARE, Times(aware=t("2026-05-01T00:00Z")), ["sec", "nydfs"], NOW)
    assert all(r["deadlines"][0]["status"] == "not_started" for r in result["regimes"])


def test_status_and_time_left():
    times = Times(aware=t("2026-05-01T00:00Z"))
    rows = compute(BARE, times, ["nis2"], t("2026-05-01T12:00Z"))["regimes"][0]["deadlines"]
    assert [r["status"] for r in rows] == ["due_soon", "open", "open"]
    assert rows[0]["hours_left"] == 12.0
    assert compute(BARE, times, ["nis2"], t("2026-05-02T00:00Z"))["regimes"][0]["deadlines"][0]["status"] == "overdue"


def test_zones():
    assert parse_time("2026-05-01T09:00", parse_zone("+02:00")) == t("2026-05-01T07:00Z")
    with pytest.raises(clocks.ClockError):
        parse_zone("Mars/Olympus")
    with pytest.raises(clocks.ClockError):
        parse_time("yesterday")
    with pytest.raises(clocks.ClockError):
        compute(BARE, Times(aware=NOW), ["gdpr", "ccpa"], NOW)


@pytest.fixture(scope="module")
def demo(tmp_path_factory):
    out = tmp_path_factory.mktemp("v19") / "aitm"
    assert main(["demo", "--scenario", "aitm", "--out", str(out)]) == 0
    return out / "report"


def test_facts_cite_records_and_blanks_are_marked(demo):
    case = json.loads((demo / "case.json").read_text(encoding="utf-8"))
    result = compute(case, Times(aware=t("2026-11-13T15:30Z")), ["gdpr"], NOW)
    facts = {f["key"]: f for f in result["regimes"][0]["facts"]}
    assert facts["accounts"]["value"] and facts["accounts"]["evidence"]
    assert facts["when_started"]["evidence"]
    assert facts["actions"]["value"] is None  # nothing in the journal yet
    for item in facts.values():
        if item["value"] and item["key"] not in ("when_aware", "root_cause", "ongoing"):
            assert item["evidence"], item["key"]
            assert all(e in case["evidence"] or e.startswith("journal:") for e in item["evidence"]), item["key"]
    text = clocks.markdown(result)
    assert "Not supported by the evidence" in text and "To fill in by hand" in text


def test_clocks_and_review_commands(demo, capsys):
    assert main(["journal", "add", str(demo), "Revoked sessions and reset the password", "--by", "Daniel",
                 "--kind", "action"]) == 0
    code = main(["clocks", str(demo), "--aware", "2026-11-13T16:30", "--tz", "+01:00", "--regimes", "gdpr,nis2,dora",
                 "--now", "2026-11-14T12:00Z"])
    out = capsys.readouterr().out
    assert code == 1 and "OVERDUE" in out  # DORA's initial notification was due at 19:30 UTC on the 13th
    saved = json.loads((demo / "clocks.json").read_text(encoding="utf-8"))
    actions = next(f for f in saved["regimes"][0]["facts"] if f["key"] == "actions")
    assert "Revoked sessions" in actions["value"] and actions["evidence"] == ["journal:1"]
    assert main(["review", str(demo)]) == 0
    text = (demo / "review.md").read_text(encoding="utf-8")
    for heading in ("Executive timeline", "Techniques (MITRE ATT&CK)", "NIST CSF 2.0", "Reporting deadlines"):
        assert heading in text
    assert "| Detection | The organization became aware |" in text and "RS.AN-06" in text
    assert main(["clocks", str(demo), "--aware", "soon"]) == 2


def test_attack_layer(demo):
    case = json.loads((demo / "case.json").read_text(encoding="utf-8"))
    layer = json.loads((demo / "attack-layer.json").read_text(encoding="utf-8"))
    assert layer["domain"] == "enterprise-attack" and layer["versions"]["layer"] == "4.5"
    ids = {row["techniqueID"] for row in layer["techniques"]}
    assert {"T1557", "T1564.008", "T1114.002"} <= ids
    assert all(row["score"] in (1, 2, 3) for row in layer["techniques"])
    assert attack.navigator_layer(case) == layer


def test_every_detection_maps_to_attack_or_is_listed():
    from casezero.detections import DETECTIONS, PIVOT

    unmapped = {d.id for d in [*DETECTIONS, PIVOT]} - set(attack.TECHNIQUES)
    assert unmapped == {"evasion.ai_injection", "endpoint.hayabusa"}  # no honest single technique for these
    assert all(t[0].startswith("T1") for pairs in attack.TECHNIQUES.values() for t in pairs)


def test_review_without_journal_leaves_questions(demo):
    case = json.loads((demo / "case.json").read_text(encoding="utf-8"))
    outcomes = {o["id"]: o["status"] for o in review.csf_outcomes(case, [], None, False, None)}
    assert outcomes["RS.AN-06"] == "open" and outcomes["RS.MI-01"] == "open" and outcomes["RC.RP-06"] == "open"
    assert outcomes["RS.MA-02"] == "met"
