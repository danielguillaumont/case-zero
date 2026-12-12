import copy
import json

from casezero.cli import main
from casezero.diff import compare, headline, markdown
from casezero.ingest import ingest
from casezero.synth import generate
from casezero.triage import analyze, load_overrides


def _cut(src, dst, before):
    """Copy an evidence folder keeping only records older than ``before`` (a morning pull)."""
    for path in src.rglob("*.json"):
        records = json.loads(path.read_text(encoding="utf-8"))
        key = {"SignInLogs": "createdDateTime", "AuditLogs": "activityDateTime", "UnifiedAuditLog": "CreationTime"}[path.parent.name]
        target = dst / path.relative_to(src)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps([r for r in records if r[key] < before]), encoding="utf-8")


def _cases(tmp_path):
    truth = generate("aitm", 5, tmp_path / "src")
    _cut(tmp_path / "src" / "evidence", tmp_path / "morning", truth["attack"]["start"][:10])
    overrides = load_overrides(tmp_path / "src" / "ground_truth.json")
    return truth, analyze(ingest(tmp_path / "morning"), overrides=overrides), analyze(ingest(tmp_path / "src" / "evidence"), overrides=overrides)


def test_new_compromise_shows_up_as_worse(tmp_path):
    truth, morning, now = _cases(tmp_path)
    d = compare(morning, now)
    assert d["worse"] and not d["unchanged"]
    assert d["verdict"] == {"from": "no_evidence", "to": "confirmed"}
    assert d["accounts"]["new"] == [{"user": truth["victim"], "verdict": "confirmed"}]
    assert {f["detection"] for f in d["findings"]["new"]} >= {"mailbox.suspicious_inbox_rule", "signin.scripted_client"}
    assert any(h["what"] == "." for h in d["footholds"]["new"])
    assert "192.0.2.10" in d["indicators"]["new"]
    assert headline(d).startswith("Since the previous run: verdict no_evidence -> confirmed, 1 new account(s) at risk")
    assert "## Accounts newly at risk" in markdown(d)


def test_same_case_is_unchanged_and_cleanup_is_not_worse(tmp_path):
    _, _, now = _cases(tmp_path)
    assert compare(now, now)["unchanged"] and headline(compare(now, now)) == "No change since the previous run."
    cleaned = copy.deepcopy(now)
    for account in cleaned["accounts"]:
        account["answers"]["persistence"]["items"] = []
    d = compare(now, cleaned)
    assert not d["worse"] and d["footholds"]["removed"] and not d["footholds"]["new"]


def test_cli_diff_and_triage_previous(tmp_path, capsys):
    truth, morning, _ = _cases(tmp_path)
    old = tmp_path / "old.json"
    old.write_text(json.dumps(morning), encoding="utf-8")
    out = tmp_path / "report"
    assert main(["triage", str(tmp_path / "src" / "evidence"), "--ip-context", str(tmp_path / "src" / "ground_truth.json"),
                 "--out", str(out), "--previous", str(old)]) == 0
    assert "Since the previous run" in capsys.readouterr().out
    case = json.loads((out / "case.json").read_text(encoding="utf-8"))
    assert case["since_last_run"]["worse"]
    page = (out / "report.html").read_text(encoding="utf-8")
    assert 'id="since"' in page and 'href="#since"' in page and "Newly at risk" in page
    assert main(["diff", str(old), str(out / "case.json")]) == 1
    assert "# Since the previous run" in capsys.readouterr().out
    assert main(["diff", str(out / "case.json"), str(out / "case.json"), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["unchanged"] is True
    assert main(["diff", str(old), str(tmp_path / "missing.json")]) == 2
