import json
from pathlib import Path

import pytest

from casezero.checks import CheckError, load, run_examples
from casezero.cli import main
from casezero.ingest import ingest
from casezero.report import render
from casezero.synth import generate
from casezero.triage import analyze, load_overrides

STARTER = Path(__file__).resolve().parents[1] / "examples" / "checks"

RULE_CHECK = """
[[check]]
id = "custom.invoice_rule"
title = "Rule on invoice words"
severity = "high"
phase = "defense_evasion"
logs = ["ual"]
operations = ["New-InboxRule"]
where = [{ field = "details.parameters", op = "matches", value = "(?i)invoice" }]
summary = "Rule {details.parameters.Name} by {user} from {ip}."
"""


def test_starter_checks_pass_their_own_examples(capsys):
    results = run_examples(load([STARTER]))
    assert len(results) >= 6 and all(r["ok"] for r in results), results
    assert main(["checks", "test", str(STARTER)]) == 0
    assert "6 of 6 example(s) passed" in capsys.readouterr().out


def test_failing_example_fails_the_run(tmp_path, capsys):
    (tmp_path / "c.toml").write_text(RULE_CHECK + """
[[check.expect]]
fires = true
records = [{ log = "ual", operation = "New-InboxRule", user = "a@x.com", details = { parameters = { Name = "news" } } }]
""", encoding="utf-8")
    assert main(["checks", "test", str(tmp_path)]) == 1
    assert "FAIL custom.invoice_rule example 1" in capsys.readouterr().out


@pytest.mark.parametrize("bad, message", [
    ('[[check]]\nid = "invoice"\ntitle = "t"\nsummary = "s"\nlogs = ["ual"]\noperations = ["x"]\n', "custom."),
    ('[[check]]\nid = "custom.a1"\ntitle = "t"\nsummary = "s"\nlogs = ["nope"]\noperations = ["x"]\n', "unknown log"),
    ('[[check]]\nid = "custom.a1"\ntitle = "t"\nsummary = "s"\nlogs = ["ual"]\n', "match every record"),
    ('[[check]]\nid = "custom.a1"\ntitle = "t"\nsummary = "s"\nlogs = ["ual"]\nwhere = [{ field = "__class__", op = "exists" }]\n', "unknown field"),
    ('[[check]]\nid = "custom.a1"\ntitle = "t"\nsummary = "s"\nlogs = ["ual"]\nwhere = [{ field = "ip", op = "matches", value = "(a+)+$" }]\n', "nested repetition"),
    ('[[check]]\nid = "custom.a1"\ntitle = "t"\nsummary = "{__import__}"\nlogs = ["ual"]\noperations = ["x"]\n', "placeholder"),
    ('[[check]]\nid = "custom.a1"\ntitle = "t"\nsummary = "s"\nlogs = ["ual"]\noperations = ["x"]\nrun = "rm -rf /"\n', "unknown key"),
    ('import = "x"\n', "only [[check]]"),
])
def test_bad_checks_are_refused_with_a_reason(tmp_path, bad, message):
    (tmp_path / "bad.toml").write_text(bad, encoding="utf-8")
    with pytest.raises(CheckError, match=message.replace("[", r"\[").replace("(", r"\(")):
        load([tmp_path])


def test_custom_check_findings_join_the_case(tmp_path):
    generate("aitm", 4, tmp_path)
    (tmp_path / "checks").mkdir()
    (tmp_path / "checks" / "mine.toml").write_text(RULE_CHECK, encoding="utf-8")
    checks = load([tmp_path / "checks"])
    case = analyze(ingest(tmp_path / "evidence"), overrides=load_overrides(tmp_path / "ground_truth.json"), checks=checks)
    custom = [f for f in case["findings"] if f["detection"] == "custom.invoice_rule"]
    assert custom and custom[0]["facts"]["custom"] is True and custom[0]["severity"] == "high"
    assert all(i in case["evidence"] for i in custom[0]["evidence"])
    assert "custom.invoice_rule" in [d["id"] for d in case["detections"]]
    assert case["tool"]["custom_checks"]["checks"] == ["custom.invoice_rule"]
    page = render(case)
    assert "1 custom check(s) from mine.toml" in page

    out = tmp_path / "report"
    assert main(["triage", str(tmp_path / "evidence"), "--out", str(out), "--checks", str(tmp_path / "checks")]) in (0, 1)
    saved = json.loads((out / "case.json").read_text(encoding="utf-8"))
    assert any(f["detection"] == "custom.invoice_rule" for f in saved["findings"])


def test_threshold_counts_per_user_in_a_window(tmp_path):
    (tmp_path / "c.toml").write_text("""
[[check]]
id = "custom.fails"
title = "Many failures"
logs = ["entra_signin"]
operations = ["SignIn"]
where = [{ field = "success", op = "equals", value = false }]
threshold = { count = 3, within = "5m", per = "ip" }
summary = "{count} failures from {ip}"

  [[check.expect]]
  fires = 1
  records = [
    { log = "entra_signin", operation = "SignIn", user = "a@x.com", ip = "203.0.113.1", success = false, time = "2026-01-01T00:00:00Z" },
    { log = "entra_signin", operation = "SignIn", user = "b@x.com", ip = "203.0.113.1", success = false, time = "2026-01-01T00:01:00Z" },
    { log = "entra_signin", operation = "SignIn", user = "c@x.com", ip = "203.0.113.1", success = false, time = "2026-01-01T00:02:00Z" },
    { log = "entra_signin", operation = "SignIn", user = "c@x.com", ip = "203.0.113.2", success = false, time = "2026-01-01T00:02:00Z" },
  ]
""", encoding="utf-8")
    results = run_examples(load([tmp_path]))
    assert results[0]["ok"], results
