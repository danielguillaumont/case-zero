import json

from casezero.cli import main
from casezero.ingest import ingest
from casezero.report import render
from casezero.synth import generate
from casezero.triage import analyze, load_overrides


def test_report_escapes_attacker_controlled_text(tmp_path):
    generate("aitm", 4, tmp_path)
    ual = tmp_path / "evidence" / "UnifiedAuditLog" / "UAL.json"
    records = json.loads(ual.read_text(encoding="utf-8"))
    for record in records:
        for param in record.get("Parameters", []):
            if param["Name"] == "Name" and param["Value"] == ".":
                param["Value"] = "<script>alert(1)</script>"
    ual.write_text(json.dumps(records), encoding="utf-8")

    case = analyze(ingest(tmp_path / "evidence"), overrides=load_overrides(tmp_path / "ground_truth.json"))
    page = render(case)
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert page.count("<script>") == 1  # only the report's own copy-button script


def test_report_links_every_cited_event(tmp_path):
    generate("mfa_fatigue", 2, tmp_path)
    case = analyze(ingest(tmp_path / "evidence"), overrides=load_overrides(tmp_path / "ground_truth.json"))
    page = render(case)
    for account in case["accounts"]:
        for answer in account["answers"].values():
            for event_id in answer.get("evidence", [])[:6]:
                assert f'href="#ev-{event_id}"' in page
                assert f'id="ev-{event_id}"' in page
    assert "192[.]0[.]2[.]44" in page  # indicators are defanged


def test_clean_report_says_no_evidence(tmp_path):
    generate("clean", 3, tmp_path)
    page = render(analyze(ingest(tmp_path / "evidence")))
    assert "No evidence of compromise in these logs" in page
    assert "What these logs cannot tell us" in page


def test_cli_triage_and_demo(tmp_path, capsys):
    assert main(["demo", "--out", str(tmp_path / "demo")]) == 0
    output = capsys.readouterr().out
    assert "Compromised (confirmed)" in output
    case = json.loads((tmp_path / "demo" / "report" / "case.json").read_text(encoding="utf-8"))
    assert case["verdict"] == "confirmed"
    assert (tmp_path / "demo" / "report" / "report.html").stat().st_size > 10_000


def test_dataset_is_reproducible_and_verifiable(tmp_path):
    from casezero.synth.dataset import build, verify

    first = build(tmp_path / "a", [1, 2])
    second = build(tmp_path / "b", [1, 2])
    assert first["files"] == second["files"]
    assert first["cases"] == 8
    assert verify(tmp_path / "a") == []
    target = tmp_path / "a" / "aitm-001" / "ground_truth.json"
    target.write_text(target.read_text() + " ", encoding="utf-8")
    assert verify(tmp_path / "a") == ["hash mismatch aitm-001/ground_truth.json"]
