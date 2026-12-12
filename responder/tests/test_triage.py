"""Grade the detection pack and verdicts against labeled synthetic incidents.

This is the regression gate for detection logic: every seed of every attack
scenario must be found and attributed to the right account, every attacker
action must be cited as evidence, and no benign look-alike may produce a
medium or high finding.
"""

from pathlib import Path

import pytest

from casezero.detections import SEVERITY_ORDER
from casezero.ingest import ingest
from casezero.synth import generate
from casezero.triage import TriageInput, analyze, run

SEEDS = range(1, 21)
ATTACKS = ("aitm", "mfa_fatigue", "oauth_consent", "device_code", "spray", "app_persistence", "aitm_spread")


def _triage(tmp_path: Path, scenario: str, seed: int, with_context: bool = True):
    out = tmp_path / f"{scenario}-{seed}"
    truth = generate(scenario, seed, out)
    case = run(TriageInput(out / "evidence", ip_context=out / "ground_truth.json" if with_context else None))
    return truth, case


def _record_ids(case, event_ids):
    return {case["evidence"][i]["provenance"]["record_id"] for i in event_ids if i in case["evidence"]}


def _serious(case):
    return [f for f in case["findings"] if SEVERITY_ORDER[f["severity"]] >= SEVERITY_ORDER["medium"]]


@pytest.mark.parametrize("seed", SEEDS)
def test_clean_tenant_has_no_serious_findings(tmp_path, seed):
    _, case = _triage(tmp_path, "clean", seed)
    assert case["verdict"] == "no_evidence"
    assert _serious(case) == []


@pytest.mark.parametrize("seed", SEEDS)
@pytest.mark.parametrize("scenario", ATTACKS)
def test_attack_is_confirmed_on_the_right_account_only(tmp_path, scenario, seed):
    truth, case = _triage(tmp_path, scenario, seed)
    accounts = {a["user"]: a for a in case["accounts"]}
    assert case["verdict"] == "confirmed"
    victims = {truth["victim"]} | {v["user"] for v in truth["attack"].get("additional_victims", [])}
    for victim in victims:
        assert accounts[victim]["verdict"] == "confirmed", victim
    others = [a for user, a in accounts.items() if user not in victims and a["verdict"] != "no_evidence"]
    assert others == [], f"false positives on {[(a['user'], a['verdict']) for a in others]}"


@pytest.mark.parametrize("seed", SEEDS)
@pytest.mark.parametrize("scenario", ATTACKS)
def test_key_attacker_records_are_cited(tmp_path, scenario, seed):
    truth, case = _triage(tmp_path, scenario, seed)
    account = next(a for a in case["accounts"] if a["user"] == truth["victim"])
    attack = truth["attack"]
    cited = _record_ids(case, [i for f in case["findings"] for i in f["evidence"]])

    for item in attack["persistence"]:
        assert item["record_id"] in cited, f"persistence {item['type']} not cited"
    for action in attack["actions"]:
        assert set(action["record_ids"]) <= cited, f"action {action['type']} not fully cited"
    if attack["first_malicious_signin"]:
        first = account["answers"]["first_access"]
        assert _record_ids(case, first["evidence"]) == {attack["first_malicious_signin"]}
    assert set(attack["attacker_ips"]) <= set(case["blast_radius"]["indicators"]["ips"]) or not attack["first_malicious_signin"]
    for extra in attack.get("additional_victims", []):
        second = next(a for a in case["accounts"] if a["user"] == extra["user"])
        assert _record_ids(case, second["answers"]["first_access"]["evidence"]) == {extra["first_malicious_signin"]}
        for item in extra["persistence"]:
            assert item["record_id"] in cited


@pytest.mark.parametrize("seed", SEEDS)
@pytest.mark.parametrize("scenario", ("clean",) + ATTACKS)
def test_benign_lookalikes_never_raise_serious_findings(tmp_path, scenario, seed):
    truth, case = _triage(tmp_path, scenario, seed)
    controls = {rid for ids in truth["benign_control_record_ids"].values() for rid in ids}
    flagged = _record_ids(case, [i for f in _serious(case) for i in f["evidence"]])
    assert not (controls & flagged)


def test_answers_name_the_technique(tmp_path):
    _, aitm = _triage(tmp_path, "aitm", 1)
    _, fatigue = _triage(tmp_path, "mfa_fatigue", 1)
    _, consent = _triage(tmp_path, "oauth_consent", 1)
    assert "stolen session token" in aitm["accounts"][0]["answers"]["mfa_bypass"]["answer"]
    assert "MFA fatigue" in fatigue["accounts"][0]["answers"]["mfa_bypass"]["answer"]
    assert "No attacker sign-in" in consent["accounts"][0]["answers"]["first_access"]["answer"]
    assert "Assume yes" in aitm["accounts"][0]["answers"]["still_active"]["answer"]
    steps = " ".join(s["step"] for s in fatigue["accounts"][0]["remediation"])
    assert "external forwarding" in steps and "MFA method" in steps


def test_v4_answers_name_the_technique(tmp_path):
    _, device = _triage(tmp_path, "device_code", 2)
    _, spray = _triage(tmp_path, "spray", 2)
    _, app = _triage(tmp_path, "app_persistence", 2)
    assert "Device code phishing" in device["accounts"][0]["answers"]["mfa_bypass"]["answer"]
    assert "Password spray" in spray["accounts"][0]["answers"]["mfa_bypass"]["answer"]
    assert "Clinic Scheduling Connector" in app["accounts"][0]["answers"]["persistence"]["answer"]
    detections = {f["detection"] for f in device["findings"] + spray["findings"] + app["findings"] if f["severity"] == "high"}
    assert {"signin.device_code_phish", "files.anonymous_sharing", "signin.spray_success",
            "identity.app_credential_added"} <= detections
    steps = " ".join(s["step"] for s in device["accounts"][0]["remediation"])
    assert "device code flow" in steps and "sharing links" in steps


@pytest.mark.parametrize("seed", range(1, 6))
def test_blast_radius_links_the_second_victim_to_the_first(tmp_path, seed):
    truth, case = _triage(tmp_path, "aitm_spread", seed)
    second = truth["attack"]["additional_victims"][0]["user"]
    blast = case["blast_radius"]
    assert blast["origin_accounts"] == [truth["victim"]]
    row = next(r for r in blast["accounts"] if r["user"] == second)
    assert row["relation"] == "compromised" and row["linked_to"] == [truth["victim"]]
    assert "203.0.113.77" in row["indicators"]
    pivots = [f for f in case["findings"] if f["detection"] == "pivot.shared_infrastructure"]
    assert {f["user"] for f in pivots} == {second}
    assert blast["messages_sent"][0]["user"] == truth["victim"]


def test_blast_radius_lists_spray_targets(tmp_path):
    truth, case = _triage(tmp_path, "spray", 2)
    rows = case["blast_radius"]["accounts"]
    assert {r["relation"] for r in rows} == {"targeted"}
    assert len(rows) == 7 and truth["victim"] not in {r["user"] for r in rows}


def test_v4_lookalikes_stay_low(tmp_path):
    """The admin's Azure CLI device code sign-in, cert rollover and role change come from the office."""
    _, case = _triage(tmp_path, "spray", 4)
    admin = [f for f in case["findings"] if f["user"].startswith("avery.chen") and f["detection"].startswith("identity.")]
    assert admin and all(f["severity"] == "low" for f in admin)
    assert not any(f["detection"] == "signin.device_code_phish" for f in case["findings"])


@pytest.mark.parametrize("scenario", ATTACKS)
def test_attacks_are_still_caught_without_ip_context(tmp_path, scenario):
    """With only what the logs carry (country and ASN from sign-ins), verdicts hold."""
    truth, case = _triage(tmp_path, scenario, 3, with_context=False)
    victim = next(a for a in case["accounts"] if a["user"] == truth["victim"])
    assert victim["verdict"] in ("confirmed", "likely")


def test_missing_sources_are_stated(tmp_path):
    generate("oauth_consent", 2, tmp_path)
    (tmp_path / "evidence" / "AuditLogs" / "AuditLogs.json").unlink()
    case = analyze(ingest(tmp_path / "evidence"))
    topics = [note["topic"] for note in case["cannot_determine"]]
    assert "No Entra audit logs provided" in topics
    assert {s["detection"] for s in case["skipped_detections"]} >= {"identity.oauth_consent", "identity.mfa_method_added"}


def test_case_hash_is_reproducible(tmp_path):
    generate("aitm", 9, tmp_path)
    first = run(TriageInput(tmp_path / "evidence", ip_context=tmp_path / "ground_truth.json"))
    second = run(TriageInput(tmp_path / "evidence", ip_context=tmp_path / "ground_truth.json"))
    assert first["case_sha256"] == second["case_sha256"]
