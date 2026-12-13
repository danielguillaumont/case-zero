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


def test_interactive_report_timeline_filters_and_nav(tmp_path):
    import re

    generate("aitm_spread", 7, tmp_path)
    case = analyze(ingest(tmp_path / "evidence"), overrides=load_overrides(tmp_path / "ground_truth.json"))
    page = render(case)
    steps = sum(len(a["storyline"]) for a in case["accounts"] if a["verdict"] != "no_evidence")
    assert page.count('<li id="step-') == steps > 0
    assert 'id="timeline"' in page and 'select data-filter="account"' in page
    assert f'<span id="shown">{steps}</span> of {steps} steps' in page
    for account in case["accounts"]:
        if account["verdict"] == "confirmed":
            assert f'data-account="{account["user"]}"' in page
            for ip in account["attacker_ips"]:
                assert re.search(rf'data-text="[^"]*{re.escape(ip)}', page), ip  # searchable by attacker IP
    for anchor in re.findall(r'<nav class="bar".*?</nav>', page, re.S)[0].split('href="#')[1:]:
        assert f'id="{anchor.split(chr(34))[0]}"' in page  # every nav link has a target
    assert "prefers-color-scheme: dark" in page and 'id="theme"' in page
    assert "http://" not in page.split("<main>")[0] and "src=" not in page  # still one offline file


def test_clean_report_has_no_empty_timeline(tmp_path):
    generate("clean", 3, tmp_path)
    page = render(analyze(ingest(tmp_path / "evidence")))
    assert 'id="timeline"' not in page and 'href="#timeline"' not in page
    nav = page.split('<nav class="bar"', 1)[1].split("</nav>", 1)[0]
    for anchor in nav.split('href="#')[1:]:
        assert f'id="{anchor.split(chr(34))[0]}"' in page


def test_workbench_lists_every_cited_record_with_pivots(tmp_path):
    import re

    generate("aitm_spread", 7, tmp_path)
    case = analyze(ingest(tmp_path / "evidence"), overrides=load_overrides(tmp_path / "ground_truth.json"))
    page = render(case)
    bench = page.split('<section id="workbench">', 1)[1].split("</section>", 1)[0]
    rows = re.findall(r"<tr data-account=", bench)
    assert len(rows) == len(case["evidence"]) > 0
    assert 'href="#workbench"' in page and page.index('id="workbench"') < page.index('id="evidence"')
    for account in case["accounts"]:
        for ip in account["attacker_ips"]:
            assert f'data-k=ip data-v="{ip}"' in bench  # attacker IPs are one-click pivots
    for event_id in case["evidence"]:
        assert f'href="#ev-{event_id}"' in bench


def test_workbench_escapes_pivot_values(tmp_path):
    generate("aitm", 4, tmp_path)
    case = analyze(ingest(tmp_path / "evidence"), overrides=load_overrides(tmp_path / "ground_truth.json"))
    event = next(iter(case["evidence"].values()))
    event["details"]["host"] = '"><img src=x onerror=alert(1)>'
    page = render(case)
    assert "<img src=x" not in page
    assert 'data-host="&quot;&gt;&lt;img src=x onerror=alert(1)&gt;"' in page


def test_clean_report_has_no_workbench(tmp_path):
    generate("clean", 3, tmp_path)
    case = analyze(ingest(tmp_path / "evidence"))
    if not case["evidence"]:
        assert 'id="workbench"' not in render(case)
