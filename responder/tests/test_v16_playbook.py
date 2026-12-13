"""The 2026 playbook: ConsentFix, help desk social engineering, fake help desk Teams chats, and the sign-in kinds
they show up in."""

import json

import pytest

from casezero.evaluate import grade
from casezero.ingest import ingest
from casezero.model import Provenance
from casezero.parsers import entra_signin
from casezero.synth import generate
from casezero.triage import TriageInput, run

PROV = Provenance(file="x.json", locator="1", record_sha256="0" * 64)


def _case(tmp_path, scenario, seed=3, **options):
    truth = generate(scenario, seed, tmp_path, **options)
    case = run(TriageInput(tmp_path / "evidence", ip_context=tmp_path / "ground_truth.json"))
    return truth, case


def _findings(case, detection, user=None):
    return [f for f in case["findings"] if f["detection"] == detection and (user is None or f["user"] == user)]


# ------------------------------------------------------------------ sign-in kinds


def test_non_interactive_and_service_principal_sign_ins_are_told_apart():
    user = entra_signin.parse({"createdDateTime": "2026-03-01T10:00:00Z", "userPrincipalName": "a@contoso.com",
                               "ipAddress": "192.0.2.1", "status": {"errorCode": 0},
                               "signInEventTypes": ["nonInteractiveUser"]}, PROV)
    assert user.user == "a@contoso.com" and user.details["signin_type"] == "nonInteractiveUser"
    app = entra_signin.parse({"createdDateTime": "2026-03-01T10:00:00Z", "ipAddress": "192.0.2.1",
                              "servicePrincipalId": "sp", "servicePrincipalName": "Invoice Sync",
                              "status": {"errorCode": 0}}, PROV)
    assert app.user is None and app.details["signin_type"] == "servicePrincipal"
    assert app.details["service_principal"] == "Invoice Sync"


def test_older_exports_parse_exactly_as_before():
    event = entra_signin.parse({"createdDateTime": "2026-03-01T10:00:00Z", "userPrincipalName": "a@contoso.com",
                                "ipAddress": "192.0.2.1", "isInteractive": False, "status": {"errorCode": 0}}, PROV)
    assert "signin_type" not in event.details and event.details["interactive"] is False


# ------------------------------------------------------------------ ConsentFix


def test_consentfix_is_confirmed_and_the_attacker_server_named(tmp_path):
    truth, case = _case(tmp_path, "consentfix")
    victim = next(a for a in case["accounts"] if a["user"] == truth["victim"])
    assert victim["verdict"] == "confirmed"
    finding = _findings(case, "signin.first_party_tool_abuse", truth["victim"])[0]
    assert finding["severity"] == "high" and finding["ips"] == truth["attack"]["attacker_ips"]
    assert finding["facts"]["session_linked"] is True and finding["facts"]["app"] == "Microsoft Azure CLI"
    assert "ConsentFix" in victim["answers"]["mfa_bypass"]["answer"]


def test_an_engineer_who_uses_the_azure_cli_daily_is_left_alone(tmp_path):
    truth, case = _case(tmp_path, "consentfix")
    controls = {r["id"] for r in json.loads((tmp_path / "evidence" / "SignInLogs" / "SignInLogs.json").read_text())
                if r["id"] in truth["benign_control_record_ids"]["entra_signin"] and r["appDisplayName"] == "Microsoft Azure CLI"}
    assert len(controls) >= 10
    developers = {f["user"] for f in _findings(case, "signin.first_party_tool_abuse")} - {truth["victim"]}
    assert not developers


@pytest.mark.parametrize("options", [{"randomize": True}, {"randomize": True, "evasive": True}])
def test_consentfix_is_caught_when_the_attacker_hides(tmp_path, options):
    truth, case = _case(tmp_path, "consentfix", seed=1017, **options)
    result = grade(truth, case)
    assert result["victims"][truth["victim"]] in ("confirmed", "likely") and not result["false_accounts"]
    assert all(f["true_positive"] for f in result["findings"])


def test_a_first_sign_in_to_a_developer_tool_that_stays_home_is_only_low(tmp_path):
    truth, case = _case(tmp_path, "device_code")  # its IT admin signs in to the Azure CLI once, from the office
    found = _findings(case, "signin.first_party_tool_abuse")
    assert found and all(f["severity"] == "low" for f in found)


# ------------------------------------------------------------------ help desk


def test_help_desk_takeover_is_confirmed_and_explained(tmp_path):
    truth, case = _case(tmp_path, "helpdesk_vishing")
    victim = next(a for a in case["accounts"] if a["user"] == truth["victim"])
    assert victim["verdict"] == "confirmed"
    takeover = _findings(case, "identity.helpdesk_reset_takeover", truth["victim"])[0]
    assert takeover["ips"] == truth["attack"]["attacker_ips"] and takeover["facts"]["mfa_registered"]
    assert "Help desk social engineering" in victim["answers"]["mfa_bypass"]["answer"]


def test_staff_who_only_got_the_fake_help_desk_chat_are_flagged_not_convicted(tmp_path):
    truth, case = _case(tmp_path, "helpdesk_vishing")
    targets = set(truth["attack"]["lure"]["targets"])
    chatted = {f["user"] for f in _findings(case, "teams.external_helpdesk_chat")}
    assert chatted == targets
    verdicts = {a["user"]: a["verdict"] for a in case["accounts"]}
    assert all(verdicts[u] == "possible" for u in targets - {truth["victim"]})


def test_a_supplier_chat_and_the_real_help_desk_chat_are_not_flagged(tmp_path):
    truth, case = _case(tmp_path, "helpdesk_vishing")
    controls = set(truth["benign_control_record_ids"]["ual"])
    cited = {case["evidence"][i]["provenance"]["record_id"] for f in case["findings"] for i in f["evidence"]}
    assert controls and not controls & cited


def test_a_routine_help_desk_reset_in_a_noisy_tenant_is_not_a_takeover(tmp_path):
    truth, case = _case(tmp_path, "aitm", seed=2003, noise=True, randomize=True)
    assert truth["noise"]
    assert not _findings(case, "identity.helpdesk_reset_takeover")


@pytest.mark.parametrize("options", [{"randomize": True}, {"randomize": True, "evasive": True},
                                     {"randomize": True, "noise": True}])
def test_help_desk_takeover_is_caught_when_the_attacker_hides(tmp_path, options):
    truth, case = _case(tmp_path, "helpdesk_vishing", seed=1029, **options)
    result = grade(truth, case)
    assert result["victims"][truth["victim"]] == "confirmed" and not result["false_accounts"]
    assert result["attacker_ips_found"] == result["attacker_ips"]


def test_containment_names_the_new_steps(tmp_path):
    from casezero.contain import build_plan

    for scenario, key in (("consentfix", "first_party_tool"), ("helpdesk_vishing", "helpdesk")):
        folder = tmp_path / scenario
        truth, case = _case(folder, scenario)
        plan = build_plan(case)
        account = next(a for a in plan["accounts"] if a["user"] == truth["victim"])
        assert key in {s["key"] for s in account["steps"]}


def test_teams_chat_is_read_from_the_audit_log(tmp_path):
    generate("helpdesk_vishing", 3, tmp_path)
    chat = next(e for e in ingest(tmp_path / "evidence").events if e.operation == "ChatCreated")
    assert chat.details["participantInfo"]["HasForeignTenantUsers"] is True
    assert chat.details["communicationType"] == "OneOnOne" and len(chat.details["members"]) == 2
