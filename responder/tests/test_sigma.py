"""Sigma rules: the strict subset Case Zero runs, and everything it refuses by name."""
import json
from pathlib import Path

import pytest

from casezero.cli import main
from casezero.ingest import ingest
from casezero.report import render
from casezero.sigma import SigmaError, SigmaSet, compile_rule, load_rules, load_yaml
from casezero.synth import generate
from casezero.triage import analyze, load_overrides

INBOX_RULE = """
title: Inbox rule created
id: 0b6c4f4e-1b7a-4c55-9b55-000000000001
status: experimental
description: A user created an inbox rule.
tags:
    - attack.defense-evasion
    - attack.t1564.008
logsource:
    product: m365
    service: exchange
detection:
    selection:
        Operation: 'New-InboxRule'
    condition: selection
level: high
"""

SIGNIN_RULE = """
title: Sign-in from the attacker's range
id: 0b6c4f4e-1b7a-4c55-9b55-000000000002
logsource:
    product: azure
    service: signinlogs
detection:
    selection:
        ipAddress|cidr:
            - '203.0.113.0/24'
            - '198.18.0.0/15'
        status.errorCode: 0
    filter:
        userPrincipalName|endswith: '@contoso.example'
    condition: selection and not filter
level: medium
"""


def rule(logsource: str, detection: str) -> str:
    """A minimal rule in block style (the parser refuses flow mappings, which SigmaHQ rules don't use)."""
    return f"title: t\nlogsource:\n{logsource}detection:\n{detection}"


SRC_M365 = "    product: m365\n"
SIMPLE = "    s:\n        a: 1\n    condition: s\n"


def write(folder: Path, name: str, text: str) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_text(text, encoding="utf-8")
    return path


def test_yaml_subset_reads_rule_shapes():
    doc = load_yaml("""
title: 'Quoted: title'
list:
    - a
    - "b # not a comment"
flow: [x, 'y', 3]
map:
    n: 12
    f: false
    z: null
block: |
    line one
    line two
""")
    assert doc["title"] == "Quoted: title"
    assert doc["list"] == ["a", "b # not a comment"]
    assert doc["flow"] == ["x", "y", 3]
    assert doc["map"] == {"n": 12, "f": False, "z": None}
    assert doc["block"].startswith("line one\nline two")


@pytest.mark.parametrize("text, message", [
    ("a: &anchor 1\nb: *anchor\n", "anchor|alias"),
    ("a: !!python/object:os.system x\n", "tag"),
    ("a: 1\n---\nb: 2\n", "document"),
])
def test_yaml_features_that_could_surprise_are_refused(text, message):
    with pytest.raises(SigmaError, match=message):
        load_yaml(text)


def test_conditions_and_modifiers():
    rule = compile_rule(SIGNIN_RULE)
    hit = {"ipAddress": "203.0.113.9", "status": {"errorCode": 0}, "userPrincipalName": "a@fabrikam.example"}
    assert rule.match(hit)
    assert not rule.match({**hit, "ipAddress": "192.0.2.1"})
    assert not rule.match({**hit, "status": {"errorCode": 50126}})
    assert not rule.match({**hit, "userPrincipalName": "a@contoso.example"})
    assert rule.level == "medium" and rule.source.value == "entra_signin"

    keywords = compile_rule("""
title: k
logsource:
    product: okta
detection:
    words:
        - 'evil*proxy'
    sel:
        eventType|contains|all: ['user.', 'session']
    condition: 1 of words or sel
""")
    assert keywords.match({"x": {"y": "an evilginx proxy"}})
    assert keywords.match({"eventType": "user.session.start"})
    assert not keywords.match({"eventType": "user.account.update"})


@pytest.mark.parametrize("logsource, detection, reason", [
    ("    product: windows\n    category: process_creation\n", SIMPLE, "category"),
    ("    product: azure\n    service: activitylogs\n", SIMPLE, "activitylogs"),
    (SRC_M365, "    s:\n        Operation|base64offset|contains: x\n    condition: s\n", "base64offset"),
    (SRC_M365, "    s:\n        Operation: x\n    condition: s | count() > 5\n", r"\|"),
    (SRC_M365, "    s:\n        Operation|re: '(a+)+$'\n    condition: s\n", "backtrack"),
    (SRC_M365, "    s:\n        Operation: x\n    condition: s and missing\n", "missing"),
])
def test_rules_that_cannot_run_exactly_are_refused_by_name(logsource, detection, reason):
    with pytest.raises(SigmaError, match=reason):
        compile_rule(rule(logsource, detection))


def test_sigma_findings_join_the_case(tmp_path):
    generate("aitm", 4, tmp_path)
    rules_dir = tmp_path / "rules"
    write(rules_dir, "inbox.yml", INBOX_RULE)
    write(rules_dir, "unsupported.yml", rule("    product: gcp\n", SIMPLE))
    rules, refused = load_rules([rules_dir])
    assert [r.title for r in rules] == ["Inbox rule created"]
    assert len(refused) == 1 and "gcp" in refused[0]["reason"]

    sigma = SigmaSet(rules, refused, tmp_path / "evidence")
    case = analyze(ingest(tmp_path / "evidence"), overrides=load_overrides(tmp_path / "ground_truth.json"), sigma=sigma)
    found = [f for f in case["findings"] if f["detection"].startswith("sigma.")]
    assert found, "the synthetic AiTM case creates inbox rules"
    assert all(f["severity"] == "low" and f["facts"]["sigma_level"] == "high" and f["phase"] == "defense_evasion"
               for f in found)
    assert all(i in case["evidence"] for f in found for i in f["evidence"])
    assert case["tool"]["sigma"]["rules"] == ["0b6c4f4e-1b7a-4c55-9b55-000000000001"]
    assert "1 Sigma rule(s)" in render(case) and "1 refused" in render(case)

    out = tmp_path / "report"
    assert main(["triage", str(tmp_path / "evidence"), "--out", str(out), "--sigma", str(rules_dir)]) in (0, 1)
    saved = json.loads((out / "case.json").read_text(encoding="utf-8"))
    assert any(f["detection"].startswith("sigma.") for f in saved["findings"])


def test_sigma_check_lists_runs_and_refusals(tmp_path, capsys):
    write(tmp_path, "a.yml", INBOX_RULE)
    write(tmp_path, "b.yml", SIGNIN_RULE)
    write(tmp_path, "c.yml", rule("    product: azure\n    service: pim\n", SIMPLE))
    assert main(["sigma", "check", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "2 rule(s) run, 1 refused." in out and "service=pim" in out
    assert main(["sigma", "check", str(tmp_path), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert len(data["runs"]) == 2 and len(data["refused"]) == 1


def test_rule_set_fingerprint_follows_the_rule_text(tmp_path):
    write(tmp_path, "a.yml", INBOX_RULE)
    first = SigmaSet(*load_rules([tmp_path]), tmp_path).sha256
    write(tmp_path, "a.yml", INBOX_RULE.replace("level: high", "level: low"))
    assert SigmaSet(*load_rules([tmp_path]), tmp_path).sha256 != first


def test_hostile_rule_text_never_runs(tmp_path):
    hostile = INBOX_RULE.replace("Inbox rule created", "<script>alert(1)</script>")
    compiled = compile_rule(hostile)
    assert compiled.title == "<script>alert(1)</script>"
    with pytest.raises(SigmaError):
        compile_rule("x" * (300 * 1024))


def test_sigma_matches_never_decide_a_verdict(tmp_path):
    generate("clean", 3, tmp_path)
    rules_dir = write(tmp_path / "rules", "noisy.yml", INBOX_RULE.replace("Operation: 'New-InboxRule'",
                                                                          "Operation: '*'")).parent
    evidence = tmp_path / "evidence"
    plain = analyze(ingest(evidence))
    noisy = analyze(ingest(evidence), sigma=SigmaSet(*load_rules([rules_dir]), evidence))
    assert any(f["detection"].startswith("sigma.") for f in noisy["findings"])
    assert noisy["verdict"] == plain["verdict"]
    assert [(a["user"], a["verdict"]) for a in noisy["accounts"] if a["verdict"] != "no_evidence"] == \
        [(a["user"], a["verdict"]) for a in plain["accounts"] if a["verdict"] != "no_evidence"]


@pytest.mark.parametrize("logsource, field, reason", [
    (SRC_M365, "eventSource", "not in the Unified Audit Log"),
    ("    product: azure\n    service: auditlogs\n", "properties.message", "not in the Entra audit export"),
    ("    product: azure\n    service: signinlogs\n", "Status", "object or list"),
])
def test_rules_for_another_schema_are_refused(logsource, field, reason):
    with pytest.raises(SigmaError, match=reason):
        compile_rule(rule(logsource, f"    s:\n        {field}: x\n    condition: s\n"))


def test_log_analytics_names_map_only_where_exact():
    compiled = compile_rule(rule("    product: azure\n    service: signinlogs\n",
                                 "    s:\n        ResultType: 50053\n        ClientApp: Other clients\n    condition: s\n"))
    assert compiled.match({"status": {"errorCode": 50053}, "clientAppUsed": "Other clients"})
    assert not compiled.match({"status": {"errorCode": 0}, "clientAppUsed": "Other clients"})
