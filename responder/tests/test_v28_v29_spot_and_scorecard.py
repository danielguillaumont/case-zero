"""v28: the daily case. v29: the scoreboard with logs missing, and grading on your own incidents."""

from datetime import date, timedelta
from pathlib import Path

import pytest

from casezero import cli, scorecard, spot
from casezero.synth import generate
from casezero.triage import TriageInput, run


@pytest.mark.parametrize("seed", range(20))
def test_cases_are_fair(seed):
    case = spot.puzzle(seed)
    assert case == spot.puzzle(seed)
    assert case["bad"] == 3 and len(case["rows"]) == 8
    assert len({(r["when"], r["what"]) for r in case["rows"]}) == 8
    for row in case["rows"]:
        assert row["why"] and "{" not in row["what"] + row["why"] and "None" not in row["what"]


def test_the_hacker_is_not_always_last():
    last = [all(r["bad"] for r in spot.puzzle(s)["rows"][-3:]) for s in range(30)]
    assert sum(last) < 10


@pytest.mark.parametrize("seed", range(5))
def test_case_zero_itself_flags_the_answers(seed, tmp_path):
    """The answer key and the product agree: every 'hacker' row belongs to the account Case Zero calls stolen."""
    case = spot.puzzle(seed)
    generate(case["scenario"], case["source"], tmp_path, randomize=True)
    triaged = run(TriageInput(evidence=tmp_path / "evidence", ip_context=tmp_path / "ground_truth.json"))
    victim = next(a for a in triaged["accounts"] if a["user"].startswith(case["who"].lower().replace(" ", ".")))
    assert victim["verdict"] in ("confirmed", "likely")
    cited = {i for f in triaged["findings"] for i in f["evidence"]}
    assert sum(r["event"] in cited for r in case["rows"] if r["bad"]) >= 2


def test_score_and_play():
    case = spot.puzzle(0)
    guilty = {n for n, r in enumerate(case["rows"], 1) if r["bad"]}
    assert spot.score(case, guilty)["perfect"]
    assert not spot.score(case, set(range(1, 9)))["perfect"]
    said = []
    assert spot.play(case, lambda _: "1, 2 99 ²", said.append)["of"] == 3
    assert case["lesson"] in said[-1]


def test_every_day_has_a_case():
    assert {spot.number_for(date(2026, 1, 1) + timedelta(days=n), 365) for n in range(365)} == set(range(365))


def test_scoreboard_with_logs_missing():
    result = scorecard.degraded([1001], ("aitm", "session_theft", "clean"), workers=1)
    board = {r["cut"]: r for r in result["board"]}
    assert board["complete"]["detection_rate"] == 1.0
    assert board["only_signins"]["victims"] == board["complete"]["victims"]
    assert all(r["false_accounts"] == 0 for r in result["board"])
    assert "Sign-in logs and nothing else" in scorecard.markdown(result)


def test_grading_on_your_own_incidents(tmp_path, capsys):
    truth = generate("aitm", 7, tmp_path / "one")
    generate("clean", 7, tmp_path / "two")
    labels = tmp_path / "labels.csv"
    labels.write_text(f"evidence,compromised\none/evidence,{truth['victim'].upper()}\ntwo/evidence,\n", encoding="utf-8")
    result = scorecard.own(labels)
    assert (result["caught"], result["victims"], result["false_accounts"], result["quiet_right"]) == (1, 1, 0, 1)
    assert truth["victim"] not in str(result)
    assert cli.main(["scorecard", "--labels", str(labels), "--out", str(tmp_path / "card.md")]) == 0
    assert "northwind" not in Path(tmp_path / "card.md").read_text(encoding="utf-8")
    labels.write_text("evidence\nx\n", encoding="utf-8")
    assert cli.main(["scorecard", "--labels", str(labels)]) == 2
