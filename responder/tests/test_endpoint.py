import pytest

from casezero.detections import SEVERITY_ORDER
from casezero.ingest import ingest
from casezero.report import render
from casezero.synth import generate
from casezero.triage import TriageInput, run


def _case(tmp_path, scenario, endpoint, seed):
    out = tmp_path / f"{scenario}-{endpoint}-{seed}"
    truth = generate(scenario, seed, out, endpoint=endpoint)
    return truth, run(TriageInput(out / "evidence", ip_context=out / "ground_truth.json"))


@pytest.mark.parametrize("seed", range(1, 6))
def test_ransomware_precursors_confirm_the_host(tmp_path, seed):
    truth, case = _case(tmp_path, "clean", "ransomware", seed)
    host = f"host:{truth['endpoint']['compromised_host']}"
    accounts = {a["user"]: a for a in case["accounts"]}
    assert accounts[host]["verdict"] == "confirmed"
    others = [u for u, a in accounts.items() if u != host and a["verdict"] != "no_evidence"]
    assert others == []
    cited = {case["evidence"][i]["provenance"]["record_id"] for f in case["findings"] for i in f["evidence"] if i in case["evidence"]}
    assert set(truth["endpoint"]["attack_record_ids"]) <= cited
    phases = {item["phase"] for item in accounts[host]["storyline"]}
    assert {"execution", "credential_access", "impact"} <= phases


@pytest.mark.parametrize("seed", range(1, 6))
def test_routine_endpoint_noise_stays_quiet(tmp_path, seed):
    _, case = _case(tmp_path, "clean", "benign", seed)
    assert case["verdict"] == "no_evidence"
    assert not [f for f in case["findings"] if SEVERITY_ORDER[f["severity"]] >= SEVERITY_ORDER["medium"]]


def test_mailbox_and_endpoint_in_one_report(tmp_path):
    truth, case = _case(tmp_path, "aitm", "ransomware", 2)
    verdicts = {a["user"]: a["verdict"] for a in case["accounts"]}
    assert verdicts[truth["victim"]] == "confirmed"
    assert verdicts[f"host:{truth['endpoint']['compromised_host']}"] == "confirmed"
    page = render(case)
    assert "Was the host compromised?" in page and "Was the account compromised?" in page
    assert "Shadow Copies Deleted Via Vssadmin" in page


def test_hayabusa_timestamp_and_levels(tmp_path):
    (tmp_path / "t.jsonl").write_text(
        '{"Timestamp":"2026-11-13 06:04:00.000 +02:00","RuleTitle":"X","Level":"crit","Computer":"PC1",'
        '"Channel":"Sec","EventID":1,"RecordID":5,"Details":{"User":"DOM\\\\bob","SrcIP":"-"},"MitreTactics":["CredAccess"]}\n',
        encoding="utf-8",
    )
    (event,) = ingest(tmp_path).events
    assert event.timestamp.isoformat() == "2026-11-13T04:04:00+00:00"
    assert event.details["level"] == "critical" and event.details["tactics"] == ["credential_access"]
    assert event.user == "dom\\bob" and event.ip is None
