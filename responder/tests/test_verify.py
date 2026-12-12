"""case-zero verify: proving the cleanup against logs collected afterwards."""

import json
from pathlib import Path

import pytest

from casezero.cli import main
from casezero.report import render_verify
from casezero.synth import generate
from casezero.synth.followup import write_followup
from casezero.triage import TriageInput, run
from casezero.verify import verify

ATTACKS = ("aitm", "mfa_fatigue", "oauth_consent", "device_code", "spray", "app_persistence", "aitm_spread")


def _case(tmp_path: Path, scenario: str, seed: int = 3):
    truth = generate(scenario, seed, tmp_path / "incident")
    case = json.loads(json.dumps(run(TriageInput(tmp_path / "incident" / "evidence",
                                                 ip_context=tmp_path / "incident" / "ground_truth.json"))))
    return truth, case


def _verify(tmp_path: Path, truth, case, outcome: str):
    write_followup(truth, tmp_path / outcome, outcome)
    return verify(case, tmp_path / outcome / "evidence")


@pytest.mark.parametrize("scenario", ATTACKS)
def test_full_cleanup_passes(tmp_path, scenario):
    truth, case = _case(tmp_path, scenario)
    result = _verify(tmp_path, truth, case, "full")
    failing = [c for c in result["checks"] if c["status"] != "pass"]
    assert result["status"] == "pass", failing
    victims = {truth["victim"]} | {v["user"] for v in truth["attack"].get("additional_victims", [])}
    assert {c["account"] for c in result["checks"]} == victims | {"tenant"}


@pytest.mark.parametrize("scenario", ATTACKS)
def test_partial_cleanup_fails_and_says_why(tmp_path, scenario):
    truth, case = _case(tmp_path, scenario)
    result = _verify(tmp_path, truth, case, "partial")
    assert result["status"] == "fail"
    by_name = {(c["account"], c["check"]): c for c in result["checks"]}
    victim = truth["victim"]
    assert by_name[(victim, "Sessions and refresh tokens revoked")]["status"] == "pass"
    if truth["attack"]["first_malicious_signin"] or scenario == "oauth_consent":
        returned = by_name[(victim, "No attacker activity since the incident")]
        assert returned["status"] == "fail" and returned["evidence"]
        assert all(event_id in result["records"] for event_id in returned["evidence"])
    for check in result["checks"]:
        if check["check"].startswith("Removed:"):
            assert check["status"] == "fail"


def test_no_cleanup_fails_every_step(tmp_path):
    truth, case = _case(tmp_path, "mfa_fatigue")
    result = _verify(tmp_path, truth, case, "none")
    statuses = {c["check"]: c["status"] for c in result["checks"] if c["account"] == truth["victim"]}
    assert statuses["Sessions and refresh tokens revoked"] == "fail"
    assert statuses["Password reset"] == "fail"
    assert [s for name, s in statuses.items() if name.startswith("Removed:")] == ["fail", "fail"]


def test_missing_audit_log_is_unknown_not_pass(tmp_path):
    truth, case = _case(tmp_path, "mfa_fatigue")
    write_followup(truth, tmp_path / "full", "full")
    (tmp_path / "full" / "evidence" / "AuditLogs" / "AuditLogs.json").unlink()
    result = verify(case, tmp_path / "full" / "evidence")
    statuses = {c["check"]: c["status"] for c in result["checks"] if c["account"] == truth["victim"]}
    assert statuses["Sessions and refresh tokens revoked"] == "unknown"
    assert statuses["Removed: New MFA method registered"] == "unknown"
    assert result["status"] == "unknown"


def test_clearing_forwarding_is_not_flagged_as_forwarding(tmp_path):
    truth, case = _case(tmp_path, "mfa_fatigue")
    write_followup(truth, tmp_path / "full", "full")
    fresh = run(TriageInput(tmp_path / "full" / "evidence"))
    assert not [f for f in fresh["findings"] if f["detection"] == "mailbox.external_forwarding"]


def test_verify_cli_writes_report_and_exit_codes(tmp_path, capsys):
    truth, case = _case(tmp_path, "aitm")
    (tmp_path / "case.json").write_text(json.dumps(case), encoding="utf-8")
    write_followup(truth, tmp_path / "full", "full")
    write_followup(truth, tmp_path / "partial", "partial")
    assert main(["verify", str(tmp_path / "case.json"), str(tmp_path / "full" / "evidence"), "--out", str(tmp_path / "ok")]) == 0
    assert main(["verify", str(tmp_path / "case.json"), str(tmp_path / "partial" / "evidence"), "--out", str(tmp_path / "bad")]) == 1
    html = (tmp_path / "bad" / "verify.html").read_text(encoding="utf-8")
    assert "Cleanup incomplete" in html and "<script>alert" not in html
    assert "Cleanup: FAIL" in capsys.readouterr().out
    assert main(["verify", str(tmp_path / "missing.json"), str(tmp_path / "full" / "evidence")]) == 2


def test_old_case_files_are_refused(tmp_path):
    truth, case = _case(tmp_path, "aitm")
    case.pop("schema_version")
    write_followup(truth, tmp_path / "full", "full")
    with pytest.raises(ValueError, match="schema_version"):
        verify(case, tmp_path / "full" / "evidence")


def test_verify_report_escapes_hostile_detail(tmp_path):
    truth, case = _case(tmp_path, "aitm")
    write_followup(truth, tmp_path / "full", "full")
    result = verify(case, tmp_path / "full" / "evidence")
    result["checks"][0]["detail"] = "<script>alert(1)</script>"
    html = render_verify(case, result)
    assert "<script>alert(1)" not in html and "&lt;script&gt;" in html
