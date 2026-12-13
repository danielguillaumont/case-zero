"""v13: profiles, sessions, sequences, finding confidence and leads."""

import json
import math
from datetime import datetime, timedelta, timezone

from casezero.enrich import Enricher
from casezero.evaluate import evaluate
from casezero.ingest import ingest
from casezero.learn import Learner, Profiles, Sequences, action, sessions
from casezero.model import Event, Provenance, Source
from casezero.report import render
from casezero.risk import FEATURES, expected_calibration_error, model, probability
from casezero.synth import generate
from casezero.triage import analyze, load_overrides

T0 = datetime(2026, 11, 2, 14, 0, tzinfo=timezone.utc)


def _event(user, minute, op="MailItemsAccessed", source=Source.UNIFIED_AUDIT_LOG, ip="203.0.113.5", ua=None, success=True):
    return Event(T0 + timedelta(minutes=minute), source, op, user, ip, ua, "Exchange", success, "CA",
                 Provenance("f", f"r{user}{minute}{op}", "a" * 64), {})


def test_sessions_split_on_gap_and_address():
    events = [_event("a@x", 0), _event("a@x", 10), _event("a@x", 50), _event("a@x", 52, ip="198.51.100.9")]
    found = sessions(events)
    assert [len(s.events) for s in found] == [2, 1, 1]


def test_new_user_borrows_from_the_tenant():
    events = [_event(f"u{i}@x", i, source=Source.ENTRA_SIGNIN, op="Sign-in", ua="Mozilla/5.0 Chrome/131") for i in range(30)]
    events.append(_event("new@x", 40, source=Source.ENTRA_SIGNIN, op="Sign-in", ua="Mozilla/5.0 Chrome/131"))
    profiles = Profiles(events, Enricher(events))
    # One event of history, but the client is what everyone uses: not very surprising.
    assert profiles.surprise(events[-1])["client"] < 1.0


def test_sequence_model_finds_the_rare_chain():
    normal = [_event("a@x", i * 5, op=op) for i, op in enumerate(["MailItemsAccessed", "Send"] * 20)]
    seq = Sequences(sessions(normal))
    assert seq.bits("mail read", "inbox rule") > seq.bits("mail read", "mail sent") + 2


def test_actions_are_coarse_and_comparable():
    assert action(_event("a@x", 0, op="New-InboxRule")) == "inbox rule"
    assert action(_event("a@x", 0, op="Sign-in", source=Source.ENTRA_SIGNIN, success=False)) == "sign-in failed"


def test_confidence_is_attached_explained_and_changes_nothing(tmp_path):
    truth = generate("aitm", 3, tmp_path)
    case = analyze(ingest(tmp_path / "evidence"), overrides=load_overrides(tmp_path / "ground_truth.json"))
    for finding in case["findings"]:
        c = finding["confidence"]
        assert 0.0 <= c["value"] <= 1.0 and isinstance(c["because"], list)
    serious = [f for f in case["findings"] if f["severity"] == "high" and f["user"] == truth["victim"]]
    low = [f for f in case["findings"] if f["severity"] == "low"]
    assert min(f["confidence"]["value"] for f in serious) > max(f["confidence"]["value"] for f in low)
    assert "% confident" in render(case)


def test_model_ships_with_its_provenance():
    shipped = model()
    assert set(shipped["weights"]) == {"bias", *FEATURES}
    training = shipped["training"]
    assert len(training["data_sha256"]) == 64 and training["calibration_error"] < 0.05
    assert all(int(part) < 1001 for part in training["seeds"].split("-"))


def test_probability_is_monotone_in_evidence():
    base = {name: 0.0 for name in FEATURES}
    weak, _ = probability(base)
    strong, reasons = probability({**base, "high": 1.0, "unfamiliar_address": 1.0, "high_unfamiliar": 1.0})
    assert strong > weak and reasons


def test_expected_calibration_error():
    assert expected_calibration_error([]) is None
    assert expected_calibration_error([(0.9, True)] * 9 + [(0.9, False)]) < 1e-9
    assert math.isclose(expected_calibration_error([(1.0, False)]), 1.0)


def test_learner_leads_without_rules_point_at_the_attacker(tmp_path):
    truth = generate("aitm", 1004, tmp_path, randomize=True, evasive=True)
    ingested = ingest(tmp_path / "evidence")
    learner = Learner(ingested.events, Enricher(ingested.events, overrides=load_overrides(tmp_path / "ground_truth.json")))
    leads = learner.leads(set(), set())
    assert leads and leads[0]["user"] == truth["victim"]
    assert leads[0]["reasons"] or leads[0]["chain"]


def test_scoreboard_reports_learning(tmp_path):
    result = evaluate([1001], scenarios=("clean", "aitm"), workdir=tmp_path)
    learning = result["learning"]
    assert learning["findings_scored"] > 0 and learning["calibration_error"] is not None
    assert "Finding confidence: calibration error" in __import__("casezero.evaluate", fromlist=["markdown"]).markdown(result)
