"""Held-out variants and the evaluation scoreboard."""

import json

import pytest

from casezero.cli import main
from casezero.evaluate import evaluate, grade, markdown
from casezero.synth import generate
from casezero.synth.tenant import CLEAN_SCENARIOS, IP_CONTEXT, SCENARIOS
from casezero.triage import TriageInput, run

ATTACKS = tuple(s for s in SCENARIOS if s not in CLEAN_SCENARIOS)


@pytest.mark.parametrize("scenario", ATTACKS)
def test_randomize_redraws_the_attacker_and_nothing_else(tmp_path, scenario):
    fixed = generate(scenario, 1001, tmp_path / "fixed")
    varied = generate(scenario, 1001, tmp_path / "varied", randomize=True)
    variant = varied["attack"]["variant"]
    assert set(fixed["attack"]["attacker_ips"]) <= set(variant["ip_map"])
    assert set(varied["attack"]["attacker_ips"]).isdisjoint(fixed["attack"]["attacker_ips"])
    for ip in varied["attack"]["attacker_ips"]:
        assert ip.startswith(("198.18.", "198.19.")) and ip in varied["ip_context"]
    assert varied["malicious_record_ids"] == fixed["malicious_record_ids"]
    assert varied["benign_control_record_ids"] == fixed["benign_control_record_ids"]
    # The attacker's IPs appear nowhere in the varied logs.
    text = "".join(p.read_text(encoding="utf-8") for p in (tmp_path / "varied" / "evidence").rglob("*.json"))
    for old in variant["ip_map"]:
        assert old not in text


def test_randomize_is_deterministic(tmp_path):
    first = generate("aitm", 1234, tmp_path / "a", randomize=True)
    second = generate("aitm", 1234, tmp_path / "b", randomize=True)
    assert first == second
    for name in ("SignInLogs/SignInLogs.json", "UnifiedAuditLog/UAL.json"):
        assert (tmp_path / "a" / "evidence" / name).read_bytes() == (tmp_path / "b" / "evidence" / name).read_bytes()


def test_randomize_leaves_clean_tenants_and_v1_alone(tmp_path):
    generate("clean", 5, tmp_path / "a")
    generate("clean", 5, tmp_path / "b", randomize=True)
    for path in (tmp_path / "a").rglob("*.json"):
        assert path.read_bytes() == (tmp_path / "b" / path.relative_to(tmp_path / "a")).read_bytes()
    assert generate("aitm", 2, tmp_path / "c")["ip_context"] == IP_CONTEXT


def test_variants_cover_the_hard_draws(tmp_path):
    """Across held-out seeds the pool must include residential proxies and browser user agents."""
    residential = browser = 0
    for seed in range(1001, 1041):
        truth = generate("aitm", seed, tmp_path / str(seed), randomize=True)
        ip = truth["attack"]["attacker_ips"][0]
        residential += not truth["ip_context"][ip]["hosting"]
        browser += any(ua.startswith("Mozilla/") for ua in truth["attack"]["variant"]["user_agents"].values())
    assert residential >= 5 and browser >= 3


def test_residential_proxy_aitm_is_still_confirmed(tmp_path):
    """The case the scoreboard found: same-source chain confirms without a hosting sign-in."""
    truth = generate("aitm_spread", 1007, tmp_path / "case", randomize=True)
    assert not any(truth["ip_context"][ip]["hosting"] for ip in truth["attack"]["variant"]["ip_map"].values())
    case = run(TriageInput(tmp_path / "case" / "evidence", ip_context=tmp_path / "case" / "ground_truth.json"))
    result = grade(truth, json.loads(json.dumps(case)))
    assert set(result["victims"].values()) == {"confirmed"}
    assert result["false_accounts"] == []


def test_held_out_scoreboard_meets_the_bar(tmp_path):
    result = evaluate(list(range(2001, 2006)), workdir=tmp_path)
    assert result["summary"]["detection_rate"] >= 0.95
    assert result["summary"]["precision"] >= 0.95
    assert result["summary"]["false_accounts"] == 0
    assert set(result["scenarios"]) == set(SCENARIOS)
    text = markdown(result)
    assert "| `aitm` | 5 |" in text and "Overall:" in text


def test_evaluate_cli_writes_the_scoreboard_and_enforces_thresholds(tmp_path, capsys):
    out = tmp_path / "score.md"
    assert main(["evaluate", "--seeds", "3001-3002", "--out", str(out), "--max-false-accounts", "0"]) == 0
    assert out.read_text(encoding="utf-8").startswith("Seeds 3001-3002")
    assert json.loads(out.with_suffix(".json").read_text(encoding="utf-8"))["randomized"] is True
    assert main(["evaluate", "--seeds", "3001", "--min-precision", "1.01"]) == 1
    assert "FAIL: precision" in capsys.readouterr().err
    assert main(["evaluate", "--seeds", "x"]) == 2
