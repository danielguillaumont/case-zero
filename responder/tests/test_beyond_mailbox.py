"""v11: rogue devices, MFA swaps, mail-flow and admin backdoors, audit tampering."""

import json

import pytest

from casezero.contain import build_plan
from casezero.ingest import ingest
from casezero.synth import generate
from casezero.triage import analyze, load_overrides

SERIOUS = {"medium", "high"}


def _case(tmp_path, scenario, seed, randomize=False, noise=False):
    truth = generate(scenario, seed, tmp_path, randomize=randomize, noise=noise)
    case = analyze(ingest(tmp_path / "evidence"), overrides=load_overrides(tmp_path / "ground_truth.json"))
    return truth, case


def _found(case, user=None):
    return {(f["detection"], f["severity"]) for f in case["findings"] if user is None or f["user"] == user}


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_device_registration_is_confirmed_with_its_persistence(tmp_path, seed):
    truth, case = _case(tmp_path, "device_registration", seed)
    victim = truth["victim"]
    account = next(a for a in case["accounts"] if a["user"] == victim)
    assert account["verdict"] == "confirmed"
    found = _found(case, victim)
    for detection in ("signin.device_code_phish", "signin.device_registration_service", "identity.device_registered",
                      "identity.mfa_swap"):
        assert (detection, "high") in found, detection
    device = next(f for f in case["findings"] if f["detection"] == "identity.device_registered")
    assert device["facts"]["rogue_name"] and device["facts"]["device"].startswith("DESKTOP-")
    assert set(account["attacker_ips"]) >= set(truth["attack"]["attacker_ips"])
    assert not [a for a in case["accounts"] if a["user"] != victim and a["verdict"] in ("confirmed", "likely")]


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_mailflow_backdoor_is_confirmed_with_every_backdoor(tmp_path, seed):
    truth, case = _case(tmp_path, "mailflow_backdoor", seed)
    victim = truth["victim"]
    assert next(a for a in case["accounts"] if a["user"] == victim)["verdict"] == "confirmed"
    found = _found(case, victim)
    for detection in ("identity.backdoor_admin", "mailflow.inbound_connector", "mailflow.transport_rule",
                      "evasion.audit_tampering"):
        assert (detection, "high") in found, detection
    backdoor = next(f for f in case["findings"] if f["detection"] == "identity.backdoor_admin")
    assert backdoor["facts"]["account"].startswith("svc-mailsync@") and "Global Administrator" in backdoor["facts"]["role"]
    rule = next(f for f in case["findings"] if f["detection"] == "mailflow.transport_rule")
    assert rule["facts"]["external"] == ["archive@mailhub-relay.example"]
    topics = [note["topic"] for note in case["cannot_determine"]] if isinstance(case["cannot_determine"], list) else []
    assert "Auditing was tampered with" in topics or "Auditing was tampered with" in json.dumps(case)


def test_remediation_names_the_new_backdoors(tmp_path):
    truth, case = _case(tmp_path, "mailflow_backdoor", 4)
    account = next(a for a in case["accounts"] if a["user"] == truth["victim"])
    steps = " ".join(s["step"] for s in account["remediation"])
    assert "Remove the inbound connector 'Partner Relay'" in steps
    assert "Remove the mail flow rule 'Compliance archive'" in steps
    assert "Delete the backdoor account svc-mailsync@" in steps and "Turn auditing back on" in steps
    plan = build_plan(case)
    keys = {s["key"] for a in plan["accounts"] for s in a["steps"]}
    assert {"connector", "transport_rule", "backdoor_admin", "audit"} <= keys


def test_rogue_device_is_in_the_containment_plan(tmp_path):
    truth, case = _case(tmp_path, "device_registration", 5)
    plan = build_plan(case)
    steps = [s for a in plan["accounts"] for s in a["steps"]]
    assert any(s["key"] == "device" and "DESKTOP-" in s["title"] for s in steps)
    assert any(s["key"] == "mfa_swap" for s in steps)


def test_replay_after_revocation_means_still_trying(tmp_path):
    truth, _ = _case(tmp_path, "device_registration", 6)
    victim = truth["victim"]
    audit_path = tmp_path / "evidence" / "AuditLogs" / "AuditLogs.json"
    signin_path = tmp_path / "evidence" / "SignInLogs" / "SignInLogs.json"
    audit = json.loads(audit_path.read_text(encoding="utf-8"))
    signins = json.loads(signin_path.read_text(encoding="utf-8"))
    audit.append({"id": "Directory_fix", "category": "UserManagement", "result": "success",
                  "activityDisplayName": "Reset user password", "activityDateTime": "2026-11-15T12:00:00Z",
                  "initiatedBy": {"user": {"userPrincipalName": "it@northwind-dental.example", "ipAddress": "198.51.100.20"}},
                  "targetResources": [{"type": "User", "userPrincipalName": victim}]})
    replay = dict(next(s for s in signins if s["ipAddress"] == truth["attack"]["attacker_ips"][1]))
    for n in range(3):
        signins.append({**replay, "id": f"replay-{n}", "createdDateTime": f"2026-11-15T13:0{n}:00Z",
                        "status": {"errorCode": 50133, "failureReason": "Session is invalid due to expiration or recent password change."}})
    audit_path.write_text(json.dumps(audit), encoding="utf-8")
    signin_path.write_text(json.dumps(signins), encoding="utf-8")
    case = analyze(ingest(tmp_path / "evidence"), overrides=load_overrides(tmp_path / "ground_truth.json"))
    answer = next(a for a in case["accounts"] if a["user"] == victim)["answers"]["still_active"]["answer"]
    assert answer.startswith("Still trying") and "AADSTS50133" in answer


@pytest.mark.parametrize("seed", [11, 12])
def test_routine_admin_work_in_a_noisy_tenant_stays_low(tmp_path, seed):
    truth, case = _case(tmp_path, "clean", seed, randomize=True, noise=True)
    assert case["verdict"] == "no_evidence"
    for detection in ("identity.device_registered", "mailflow.inbound_connector", "identity.mfa_swap"):
        mine = [f for f in case["findings"] if f["detection"] == detection]
        assert mine and all(f["severity"] == "low" for f in mine), detection


@pytest.mark.parametrize("scenario", ["device_registration", "mailflow_backdoor"])
def test_held_out_variants_are_still_caught(tmp_path, scenario):
    for seed in (1001, 1002, 1003):
        truth, case = _case(tmp_path / str(seed), scenario, seed, randomize=True, noise=True)
        assert next(a for a in case["accounts"] if a["user"] == truth["victim"])["verdict"] == "confirmed"
        assert not [a for a in case["accounts"] if a["user"] != truth["victim"] and a["verdict"] in ("confirmed", "likely")]


def test_older_scenarios_keep_their_bytes(tmp_path):
    truth = generate("device_code", 3, tmp_path)
    assert "192.0.2.201" not in json.dumps(truth["ip_context"])
    signins = (tmp_path / "evidence" / "SignInLogs" / "SignInLogs.json").read_text(encoding="utf-8")
    assert "resourceId" not in signins
