"""v12: can these logs be trusted?"""

import json

from casezero.cli import main
from casezero.ingest import ingest
from casezero.synth import generate
from casezero.triage import analyze, load_overrides


def _case(root):
    return analyze(ingest(root / "evidence"), overrides=load_overrides(root / "ground_truth.json"))


def _ual(root):
    path = root / "evidence" / "UnifiedAuditLog" / "UAL.json"
    return path, json.loads(path.read_text(encoding="utf-8"))


def test_untouched_tenants_are_intact(tmp_path):
    for scenario in ("clean", "aitm", "vendor_fraud", "okta_push"):
        generate(scenario, 3, tmp_path / scenario, randomize=True, noise=True)
        trust = _case(tmp_path / scenario)["trust"]
        assert trust["level"] == "intact", (scenario, trust["issues"])


def test_audit_switched_off_is_tampering(tmp_path):
    generate("mailflow_backdoor", 2, tmp_path)
    trust = _case(tmp_path)["trust"]
    assert trust["level"] == "tampered" and trust["issues"][0]["title"] == "Auditing was switched off"


def test_edited_record_is_tampering(tmp_path):
    generate("aitm", 4, tmp_path)
    path, records = _ual(tmp_path)
    copy = dict(records[5])
    copy["ClientIP"] = "198.51.100.250"
    records.append(copy)
    path.write_text(json.dumps(records), encoding="utf-8")
    trust = _case(tmp_path)["trust"]
    assert trust["level"] == "tampered"
    assert any(i["title"] == "Records with two different contents" and records[5]["Id"] in i["detail"] for i in trust["issues"])


def test_future_records_are_tampering(tmp_path):
    generate("clean", 4, tmp_path)
    path, records = _ual(tmp_path)
    records[0] = {**records[0], "CreationTime": "2099-01-01T00:00:00"}
    path.write_text(json.dumps(records), encoding="utf-8")
    assert _case(tmp_path)["trust"]["issues"][0]["title"] == "Records dated in the future"


def test_mailbox_that_goes_quiet_is_questionable(tmp_path):
    generate("clean", 6, tmp_path)
    path, records = _ual(tmp_path)
    counts = {}
    for r in records:
        if r.get("Workload") == "Exchange":
            counts[r["UserId"]] = counts.get(r["UserId"], 0) + 1
    user = max(counts, key=counts.get)
    kept = [r for r in records if not (r["UserId"] == user and r.get("Workload") == "Exchange"
                                       and r["CreationTime"] >= "2026-11-08")]
    path.write_text(json.dumps(kept), encoding="utf-8")
    trust = _case(tmp_path)["trust"]
    assert trust["level"] == "questionable"
    assert any(i["title"].startswith("A mailbox went quiet") and user in i["detail"] for i in trust["issues"])


def test_strict_exit_code_and_report_section(tmp_path, capsys):
    generate("mailflow_backdoor", 2, tmp_path)
    assert main(["triage", str(tmp_path / "evidence"), "--out", str(tmp_path / "r"), "--strict"]) == 3
    assert "Evidence: tampered" in capsys.readouterr().out
    html = (tmp_path / "r" / "report.html").read_text(encoding="utf-8")
    assert 'id="trust"' in html and "Can these logs be trusted?" in html
    generate("clean", 2, tmp_path / "c")
    assert main(["triage", str(tmp_path / "c" / "evidence"), "--out", str(tmp_path / "c" / "r"), "--strict"]) == 0


def test_strict_exit_code_for_a_compromise_in_intact_evidence(tmp_path):
    generate("aitm", 2, tmp_path)
    assert main(["triage", str(tmp_path / "evidence"), "--ip-context", str(tmp_path / "ground_truth.json"),
                 "--out", str(tmp_path / "r"), "--strict"]) == 1


def test_verdict_says_when_the_evidence_was_tampered_with(tmp_path):
    generate("mailflow_backdoor", 3, tmp_path)
    case = _case(tmp_path)
    assert case["verdict_text"].endswith("and the evidence was tampered with")
