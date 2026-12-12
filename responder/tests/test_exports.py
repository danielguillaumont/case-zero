"""Exports: the Timesketch timeline, the indicator list, the STIX bundle and the executive summary."""

import csv
import io
import json
import re
from pathlib import Path

import pytest

from casezero import exports
from casezero.cli import main
from casezero.report import render
from casezero.synth import generate
from casezero.triage import TriageInput, run

ATTACKS = ("aitm", "mfa_fatigue", "oauth_consent", "device_code", "spray", "app_persistence", "aitm_spread")
STIX_ID = re.compile(r"^(indicator|bundle)--[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
STIX_TIME = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d+Z$")


def _case(tmp_path: Path, scenario: str, seed: int = 3):
    truth = generate(scenario, seed, tmp_path / scenario)
    case = run(TriageInput(tmp_path / scenario / "evidence", ip_context=tmp_path / scenario / "ground_truth.json"))
    return truth, json.loads(json.dumps(case))


def _rows(text: str) -> list[dict[str, str]]:
    return list(csv.DictReader(io.StringIO(text)))


@pytest.mark.parametrize("scenario", ATTACKS)
def test_timeline_covers_every_cited_record(tmp_path, scenario):
    _, case = _case(tmp_path, scenario)
    rows = _rows(exports.timeline_csv(case))
    assert list(rows[0]) == exports.TIMELINE_FIELDS
    assert {r["event_id"] for r in rows} == set(case["evidence"])
    assert [r["datetime"] for r in rows] == sorted(r["datetime"] for r in rows)
    cited = {i for f in case["findings"] for i in f["evidence"]}
    for row in rows:
        assert row["message"] and row["timestamp_desc"]
        assert len(row["record_sha256"]) == 64
        assert bool(row["findings"]) == (row["event_id"] in cited)


@pytest.mark.parametrize("scenario", ATTACKS)
def test_indicators_name_the_attacker_and_not_the_victim(tmp_path, scenario):
    truth, case = _case(tmp_path, scenario)
    found = exports.indicators(case)
    ips = {r["value"] for r in found if r["type"] == "ipv4-addr"}
    assert ips & set(truth["attack"]["attacker_ips"]), found
    assert "203.0.113.50" not in ips  # the victim's business-trip hotel is not attacker infrastructure
    for row in found:
        assert row["context"] and row["first_seen"]


@pytest.mark.parametrize("scenario", ATTACKS)
def test_stix_bundle_is_valid_and_stable(tmp_path, scenario):
    _, case = _case(tmp_path, scenario)
    bundle = exports.stix_bundle(case)
    assert bundle["type"] == "bundle" and STIX_ID.match(bundle["id"])
    assert bundle["objects"], "an attack should yield at least one STIX indicator"
    ids = [o["id"] for o in bundle["objects"]]
    assert len(ids) == len(set(ids))
    for obj in bundle["objects"]:
        assert obj["spec_version"] == "2.1" and obj["pattern_type"] == "stix"
        assert STIX_ID.match(obj["id"])
        for key in ("created", "modified", "valid_from"):
            assert STIX_TIME.match(obj[key]), obj[key]
        assert re.match(r"^\[(ipv4-addr|ipv6-addr|email-addr):value = '.+'\]$", obj["pattern"])
    assert exports.stix_bundle(case) == bundle


def test_exports_are_byte_identical_across_runs(tmp_path):
    _, first = _case(tmp_path / "a", "aitm")
    _, second = _case(tmp_path / "b", "aitm")
    out_a, out_b = tmp_path / "out_a", tmp_path / "out_b"
    out_a.mkdir(), out_b.mkdir()
    names = exports.write_all(first, out_a)
    exports.write_all(second, out_b)
    for name in names:
        assert (out_a / name).read_bytes() == (out_b / name).read_bytes(), name


def test_formula_injection_is_neutralised():
    assert exports._cell("=HYPERLINK(\"http://x\")") == "'=HYPERLINK(\"http://x\")"
    for lead in ("+", "-", "@", "\t", "\r"):
        assert exports._cell(lead + "1").startswith("'")
    assert exports._cell("safe") == "safe"
    assert exports._cell(None) == ""
    text = exports._csv([{"message": "=cmd|' /C calc'!A0"}], ["message"])
    assert _rows(text)[0]["message"].startswith("'=")


def test_stix_pattern_escapes_quotes():
    case = {"case_sha256": "0" * 64, "scope": {"first_event": "2026-01-01T00:00:00Z", "last_event": "2026-01-02T00:00:00Z"},
            "accounts": [{"user": "a@x.example", "verdict": "confirmed"}], "ip_context": {}, "blast_radius": {},
            "findings": [{"user": "a@x.example", "severity": "high", "detection": "mailbox.external_forwarding",
                          "facts": {"forward_to": "o'brien@evil.example"}, "ips": [], "timestamp": "2026-01-01T01:00:00Z"}]}
    [obj] = exports.stix_bundle(case)["objects"]
    assert obj["pattern"] == "[email-addr:value = 'o\\'brien@evil.example']"


def test_triage_cli_writes_exports(tmp_path, capsys):
    generate("aitm", 3, tmp_path / "incident")
    code = main(["triage", str(tmp_path / "incident" / "evidence"), "--ip-context",
                 str(tmp_path / "incident" / "ground_truth.json"), "--out", str(tmp_path / "out")])
    assert code == 0
    for name in ("timeline.csv", "indicators.csv", "indicators.stix.json"):
        assert (tmp_path / "out" / name).stat().st_size > 0
    assert "Exports: timeline.csv" in capsys.readouterr().out


def test_executive_summary_leads_the_report(tmp_path):
    truth, case = _case(tmp_path, "aitm")
    html = render(case)
    assert html.index("Executive summary") < html.index("First-hour answers")
    summary = html[html.index("Executive summary"):html.index("</section>", html.index("Executive summary"))]
    assert truth["victim"] in summary
    assert "Open actions" in summary and "Revoke all sessions" in summary


def test_no_executive_summary_without_an_incident(tmp_path):
    _, case = _case(tmp_path, "clean")
    assert "Executive summary" not in render(case)
