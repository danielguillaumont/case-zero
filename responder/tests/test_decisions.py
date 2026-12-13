"""Decisions: the narrowest rule, a record of who and why, and no quiet suppression of real damage."""

from __future__ import annotations

import json
import tomllib
from datetime import date, datetime, timezone
from pathlib import Path

import pytest

from casezero.cli import main
from casezero.decisions import DecisionError, candidates, decide
from casezero.synth import generate

NOW = datetime(2026, 12, 13, 9, 0, tzinfo=timezone.utc)


@pytest.fixture()
def case_dir(tmp_path: Path) -> tuple[Path, Path, Path]:
    generate("aitm", 2, tmp_path / "gen")
    evidence, truth = tmp_path / "gen" / "evidence", tmp_path / "gen" / "ground_truth.json"
    assert main(["triage", str(evidence), "--ip-context", str(truth), "--out", str(tmp_path / "rep")]) in (0, 1)
    return tmp_path / "rep", evidence, truth


def _number(folder: Path, detection: str) -> int:
    case = json.loads((folder / "case.json").read_text(encoding="utf-8"))
    return next(n for n, f in enumerate(candidates(case), 1) if f["detection"] == detection)


def test_signin_decision_is_a_single_address_rule(case_dir) -> None:
    folder, evidence, truth = case_dir
    n = _number(folder, "signin.unfamiliar_infrastructure")
    record = decide(folder, n, 'Owner\'s "VPN"\nnew line', "Dana", date(2026, 12, 31), now=NOW)
    assert record["rule"]["kind"] == "network" and all(c.endswith("/32") for c in record["rule"]["cidrs"])
    rules = tomllib.loads((folder / "decisions.allow.toml").read_text(encoding="utf-8"))
    rule = rules["network"][0]
    assert rule["users"] == [record["finding"]["user"]] and rule["detections"] == ["signin.unfamiliar_infrastructure"]
    assert 'Owner\'s "VPN" new line (decided by Dana, 2026-12-13)' == rule["reason"]
    assert main(["decide", str(folder), "--finding", str(n), "--reason", "again", "--by", "Dana",
                 "--evidence", str(evidence), "--ip-context", str(truth)]) in (0, 1)
    case = json.loads((folder / "case.json").read_text(encoding="utf-8"))
    suppressed = [s for s in case["suppressed"] if s["detection"] == "signin.unfamiliar_infrastructure"]
    assert suppressed and "decided by Dana" in suppressed[0]["reason"]
    assert len(json.loads((folder / "decisions.json").read_text(encoding="utf-8"))) == 2


def test_post_access_damage_needs_force(case_dir) -> None:
    folder, _, _ = case_dir
    n = _number(folder, "mailbox.suspicious_inbox_rule")
    with pytest.raises(DecisionError, match="--force"):
        decide(folder, n, "rule is fine", "Dana", now=NOW)
    record = decide(folder, n, "rule is fine", "Dana", force=True, now=NOW)
    assert record["forced"] and "FORCED" in record["rule_toml"]


def test_expiry_limits_the_rule(tmp_path: Path) -> None:
    from casezero.allowlist import parse

    rule = parse({"automation": [{"reason": "x", "users": ["a@b.example"], "expires": "2026-11-05"}]})[0]
    assert rule.expires == datetime(2026, 11, 6, tzinfo=timezone.utc) and "until 2026-11-05" in rule.describe()


def test_bad_input(case_dir) -> None:
    folder, _, _ = case_dir
    with pytest.raises(DecisionError, match="no finding 999"):
        decide(folder, 999, "x", "y")
    with pytest.raises(DecisionError, match="reason"):
        decide(folder, 1, " ", "y")
    assert main(["decide", str(folder), "--list"]) == 0
