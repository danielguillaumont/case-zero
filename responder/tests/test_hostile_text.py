"""v12: attacker-controlled text can't drive the terminal or disguise itself in any output."""

import json

import pytest

from casezero import safe_text
from casezero.cli import main
from casezero.ingest import ingest
from casezero.synth import generate
from casezero.triage import analyze, load_overrides

ESC_UA = "axios/1.7.7\x1b]0;owned\x07\x1b[2J\x9b31m"
BIDI_NAME = "invoice‮gpj.exe"  # displays as invoiceexe.jpg

HOSTILE = [ESC_UA, BIDI_NAME, "a​b", "x y", "﻿head", "tag\U000e0041", "nul\x00byte", "del\x7f"]


@pytest.mark.parametrize("value", HOSTILE)
def test_terminal_output_never_carries_controls_or_invisibles(value):
    shown = safe_text.terminal(value)
    assert not any(ord(c) < 0x20 and c not in "\n\t" or 0x7f <= ord(c) <= 0x9f for c in shown)
    assert not safe_text.INVISIBLE.search(shown)
    assert "⟦U+" in shown


def test_emoji_and_plain_text_are_left_alone():
    for value in ("Projects 📁", "👩‍💻 dev team", "Zoë Ångström", "Москва"):
        assert safe_text.visible(value) == value and safe_text.terminal(value) == value
    assert safe_text.mixed_script("Москва") == [] and safe_text.mixed_script("pаypal") == ["CYRILLIC", "LATIN"]


def _poison(root):
    """Give the attacker an escape-sequence user agent and a direction-override inbox rule name."""
    signins_path = root / "evidence" / "SignInLogs" / "SignInLogs.json"
    signins = json.loads(signins_path.read_text(encoding="utf-8"))
    for record in signins:
        if record["userAgent"] == "axios/1.7.7":
            record["userAgent"] = ESC_UA
    signins_path.write_text(json.dumps(signins), encoding="utf-8")
    ual_path = root / "evidence" / "UnifiedAuditLog" / "UAL.json"
    ual = json.loads(ual_path.read_text(encoding="utf-8"))
    for record in ual:
        if record.get("Operation") == "New-InboxRule":
            for param in record["Parameters"]:
                if param["Name"] == "Name":
                    param["Value"] = BIDI_NAME
    ual_path.write_text(json.dumps(ual), encoding="utf-8")


def test_poisoned_logs_reach_no_output_raw(tmp_path, capsys):
    generate("aitm", 3, tmp_path)
    _poison(tmp_path)
    assert main(["triage", str(tmp_path / "evidence"), "--out", str(tmp_path / "r")]) == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\x9b" not in out and "‮" not in out and "⟦U+001B⟧" in out
    for name in ("report.html", "timeline.csv", "indicators.csv", "hunting.md"):
        text = (tmp_path / "r" / name).read_text(encoding="utf-8")
        assert "\x1b" not in text and "‮" not in text, name
    assert "⟦U+202E⟧" in (tmp_path / "r" / "report.html").read_text(encoding="utf-8")
    # The evidence itself is kept byte for byte.
    case = json.loads((tmp_path / "r" / "case.json").read_text(encoding="utf-8"))
    assert any(ESC_UA == (e.get("user_agent") or "") for e in case["evidence"].values())


def test_disguised_names_are_findings(tmp_path):
    generate("aitm", 5, tmp_path)
    _poison(tmp_path)
    case = analyze(ingest(tmp_path / "evidence"), overrides=load_overrides(tmp_path / "ground_truth.json"))
    hidden = [f for f in case["findings"] if f["detection"] == "evasion.hidden_text"]
    by_field = {f["facts"]["field"]: f for f in hidden}
    assert by_field["user agent"]["severity"] == "high" and by_field["user agent"]["facts"]["escape_sequence"]
    assert by_field["name"]["severity"] == "medium" and "U+202E" in by_field["name"]["facts"]["hidden"]
    assert all("\x1b" not in f["summary"] and "‮" not in f["summary"] for f in hidden)


def test_disguised_rule_name_is_left_for_a_person_to_remove(tmp_path):
    from casezero.contain import build_plan

    generate("aitm", 6, tmp_path)
    _poison(tmp_path)
    case = analyze(ingest(tmp_path / "evidence"), overrides=load_overrides(tmp_path / "ground_truth.json"))
    steps = [s for a in build_plan(case)["accounts"] for s in a["steps"]]
    rule = next(s for s in steps if s["key"].startswith("rule"))
    assert rule["key"] == "rule.manual" and "⟦U+202E⟧" in rule["title"]
