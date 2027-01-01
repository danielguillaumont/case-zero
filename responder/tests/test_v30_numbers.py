"""v30: the numbers on the site and in the README are the ones the checks produce."""

import json
import re
from pathlib import Path

import pytest

from casezero import scorecard
from casezero.detections import DETECTIONS
from casezero.synth.tenant import SCENARIOS

ROOT = Path(__file__).parents[2]
CARDS = ROOT / "docs" / "scorecards"


def test_the_published_test_count_is_not_inflated(request):
    if request.session.testscollected < 900:
        pytest.skip("only a full run knows the real count")
    assert request.session.testscollected >= json.loads((CARDS / "facts.json").read_text(encoding="utf-8"))["tests"]


def test_the_readme_states_the_real_counts():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert int(re.search(r"(\d+) detections", readme).group(1)) == len(DETECTIONS)
    attacks = len([s for s in SCENARIOS if not s.endswith("clean")])
    assert f"{attacks} kinds of attack" in readme


def test_the_published_board_is_reproducible():
    """One seed of the published scoreboard, graded again here, agrees with the published totals' shape."""
    card = json.loads((CARDS / "with-half-the-logs.json").read_text(encoding="utf-8"))
    again = scorecard.degraded([1001], workers=1)
    assert [r["cut"] for r in card["board"]] == [r["cut"] for r in again["board"]]
    assert card["scenarios"] == again["scenarios"]
    assert card["incidents"] == card["scenarios"] * 20


def test_the_markdown_and_the_data_agree():
    card = json.loads((CARDS / "with-half-the-logs.json").read_text(encoding="utf-8"))
    assert scorecard.markdown(card).strip() == (CARDS / "with-half-the-logs.md").read_text(encoding="utf-8").strip()
