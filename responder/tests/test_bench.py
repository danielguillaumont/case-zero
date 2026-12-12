import json

from casezero.cli import main
from casezero.synth.bench import build, run


def test_bench_tenant_is_valid_json_and_counted(tmp_path):
    truth = build(tmp_path, seats=12, seed=3)
    staff = json.loads((tmp_path / "evidence" / "UnifiedAuditLog" / "UAL-staff.json").read_text())
    signins = json.loads((tmp_path / "evidence" / "SignInLogs" / "SignInLogs-staff.json").read_text())
    assert {r["UserId"] for r in staff} == {f"staff{n:05d}@northwind-dental.example" for n in range(1, 5)}
    assert truth["bench"]["records"]["ual"] == truth["counts"]["ual"] + len(staff)
    assert truth["bench"]["records"]["entra_signin"] == truth["counts"]["entra_signin"] + len(signins)


def test_bench_is_deterministic(tmp_path):
    build(tmp_path / "a", seats=10, seed=2)
    build(tmp_path / "b", seats=10, seed=2)
    name = "evidence/SignInLogs/SignInLogs-staff.json"
    assert (tmp_path / "a" / name).read_bytes() == (tmp_path / "b" / name).read_bytes()


def test_bench_verdict_stays_on_the_victim_among_many_staff(tmp_path):
    result = run(tmp_path, seats=40, seed=1)
    assert result["correct"], result["flagged"]
    assert result["events"] == result["records"]


def test_cli_bench_reports_and_gates(capsys):
    assert main(["bench", "--seats", "16", "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["seats"] == 16 and result["correct"]
    assert main(["bench", "--seats", "16", "--min-rate", "100000000"]) == 1
    assert "FAIL" in capsys.readouterr().err
    assert main(["bench", "--seats", "3"]) == 2
