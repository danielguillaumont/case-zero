"""v12: the evasive attacker. Residential proxies, the victim's own browser, tidy rule names, office hours."""

import json

import pytest

from casezero.evaluate import evaluate
from casezero.ingest import ingest
from casezero.synth import generate
from casezero.synth.variants import BUSINESS_HOURS_UTC, EVASIVE_RULE_NAMES
from casezero.triage import analyze, load_overrides


def _signins(root):
    records = []
    for path in (root / "evidence").rglob("*.json"):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        rows = data.get("value", data) if isinstance(data, dict) else data
        if isinstance(rows, list):
            records += [r for r in rows if isinstance(r, dict) and "createdDateTime" in r and "ipAddress" in r]
    return records


@pytest.mark.parametrize("scenario", ["aitm", "device_code", "aitm_spread"])
def test_evasive_rewrite_hides_the_cheap_tells(tmp_path, scenario):
    truth = generate(scenario, 1004, tmp_path, randomize=True, evasive=True)
    attack = truth["attack"]
    evasive = attack["variant"]["evasive"]
    context = json.loads((tmp_path / "ground_truth.json").read_text())["ip_context"]
    for ip in attack["attacker_ips"]:
        assert context[ip]["country"] == "CA" and context[ip]["hosting"] is False
    bad = [r for r in _signins(tmp_path) if r["ipAddress"] in attack["attacker_ips"]]
    assert bad, "the attacker still signs in"
    agents = {r.get("userAgent") for r in bad if r.get("userAgent")}
    assert agents <= {evasive["user_agent"]}
    assert all(name in EVASIVE_RULE_NAMES for name in evasive["rule_names"].values())


def test_evasive_attack_moves_into_business_hours(tmp_path):
    truth = generate("aitm", 1005, tmp_path, randomize=True, evasive=True)
    attack = truth["attack"]
    first = min(r["createdDateTime"] for r in _signins(tmp_path) if r["ipAddress"] in attack["attacker_ips"])
    assert int(first[11:13]) in BUSINESS_HOURS_UTC


def test_evasive_is_deterministic(tmp_path):
    a = generate("aitm", 1006, tmp_path / "a", randomize=True, evasive=True)
    b = generate("aitm", 1006, tmp_path / "b", randomize=True, evasive=True)
    assert a == b


@pytest.mark.parametrize("scenario", ["aitm", "mfa_fatigue", "device_registration", "mailflow_backdoor"])
def test_behaviour_still_catches_the_evasive_attacker(tmp_path, scenario):
    truth = generate(scenario, 1007, tmp_path, randomize=True, evasive=True)
    case = analyze(ingest(tmp_path / "evidence"), overrides=load_overrides(tmp_path / "ground_truth.json"))
    account = next(a for a in case["accounts"] if a["user"] == truth["victim"])
    assert account["verdict"] in {"confirmed", "likely"}


def test_evasive_scoreboard_holds_the_bar(tmp_path):
    result = evaluate([1001, 1002], scenarios=("clean", "aitm", "okta_clean", "gws_aitm"), evasive=True,
                      workdir=tmp_path)
    assert result["evasive"] is True
    assert "gws_aitm" not in result["scenarios"]
    assert result["summary"]["false_accounts"] == 0
    assert result["summary"]["detection_rate"] >= 0.9
