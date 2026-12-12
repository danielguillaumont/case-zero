import copy
import re

import pytest

from casezero.hunt import indicators, kql, markdown, ps, queries
from casezero.ingest import ingest
from casezero.synth import generate
from casezero.triage import analyze, load_overrides


def _case(tmp_path, scenario, seed=4):
    truth = generate(scenario, seed, tmp_path, message_trace=True, snapshot=True)
    return truth, analyze(ingest(tmp_path / "evidence"), overrides=load_overrides(tmp_path / "ground_truth.json"))


def _kql_shape_ok(text: str) -> bool:
    """Strings closed, brackets balanced, outside of verbatim and regular string literals."""
    depth, i = 0, 0
    while i < len(text):
        c = text[i]
        if c == "@" and text[i + 1 : i + 2] in ("'", '"'):
            quote = text[i + 1]
            i += 2
            while i < len(text):
                if text[i] == quote and text[i + 1 : i + 2] == quote:
                    i += 2
                    continue
                if text[i] == quote:
                    break
                i += 1
            else:
                return False
        elif c == '"':
            i += 1
            while i < len(text) and text[i] != '"':
                i += 2 if text[i] == "\\" else 1
            if i >= len(text):
                return False
        elif c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
            if depth < 0:
                return False
        i += 1
    return depth == 0


@pytest.mark.parametrize("scenario", ["aitm", "mfa_fatigue", "oauth_consent", "aitm_spread", "dormant_rule"])
def test_queries_carry_the_indicators(tmp_path, scenario):
    truth, case = _case(tmp_path, scenario)
    found = queries(case)
    assert found
    text = "\n".join(q["query"] for q in found)
    for ip in truth["attack"]["attacker_ips"]:
        assert f"@'{ip}'" in text
    assert kql(truth["victim"]) in text or ps(truth["victim"]) in text
    for q in found:
        if q["platform"] != "Purview":
            assert _kql_shape_ok(q["query"]), q["query"]
            assert re.search(r"ago\(\d+d\)", q["query"])
    platforms = {q["platform"] for q in found}
    assert "Purview" in platforms


def test_clean_case_has_nothing_to_hunt(tmp_path):
    _, case = _case(tmp_path, "clean")
    assert queries(case) == []
    assert "nothing to hunt for" in markdown(case)


def test_hostile_values_are_quoted_or_dropped(tmp_path):
    _, case = _case(tmp_path, "aitm")
    case = copy.deepcopy(case)
    rule = next(f for f in case["findings"] if f["detection"] == "mailbox.suspicious_inbox_rule")
    rule["facts"]["rule_name"] = "x') | union SecurityEvent | where '1'=='1"
    rule["facts"]["forward_to"] = "evil'; Remove-Mailbox -Identity * -Confirm:$false; '"
    case["blast_radius"]["indicators"]["ips"] += ["not-an-ip", "10.0.0.1\n| take 1"]
    scripted = next(f for f in case["findings"] if f["detection"] == "signin.scripted_client")
    scripted["facts"]["user_agent"] = "agent\u0000with\ncontrol"
    ind = indicators(case)
    assert "not-an-ip" not in ind["ips"] and all("\n" not in ip for ip in ind["ips"])
    assert all("\n" not in ua and "\x00" not in ua for ua in ind["user_agents"])
    found = queries(case)
    for q in found:
        if q["platform"] != "Purview":
            assert _kql_shape_ok(q["query"])
    joined = "\n".join(q["query"] for q in found)
    assert "@'x'') | union SecurityEvent | where ''1''==''1'" in joined
    assert "'evil''; remove-mailbox -identity * -confirm:$false; '''" in joined
    assert "'x'') | union SecurityEvent | where ''1''==''1'" in joined  # PowerShell form, also inert


def test_report_and_exports_include_hunting(tmp_path):
    from casezero import exports
    from casezero.report import render

    _, case = _case(tmp_path, "aitm")
    page = render(case)
    assert 'id="hunt"' in page and 'href="#hunt"' in page and "EntraIdSignInEvents" in page
    out = tmp_path / "out"
    out.mkdir()
    assert "hunting.md" in exports.write_all(case, out)
    assert "```kusto" in (out / "hunting.md").read_text(encoding="utf-8")
