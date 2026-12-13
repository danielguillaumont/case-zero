"""Draft letters: right people, facts from the case, nothing sent, hostile text inert."""

from __future__ import annotations

import json
from email import message_from_bytes
from email.policy import default
from pathlib import Path

from casezero.cli import main
from casezero.letters import eml, external_parties, staff_recipients, write_letters
from casezero.synth import generate


def _case(tmp_path: Path, scenario: str, seed: int = 7) -> dict:
    generate(scenario, seed, tmp_path / "gen", message_trace=True, snapshot=True, web=True)
    assert main(["triage", str(tmp_path / "gen" / "evidence"), "--ip-context", str(tmp_path / "gen" / "ground_truth.json"),
                 "--out", str(tmp_path / "rep")]) in (0, 1)
    return json.loads((tmp_path / "rep" / "case.json").read_text(encoding="utf-8"))


def test_aitm_letters_cover_outside_recipients_staff_and_summary(tmp_path: Path) -> None:
    case = _case(tmp_path, "aitm")
    assert main(["letters", str(tmp_path / "rep"), "--org", "Northwind Dental", "--contact", "Dana, 555-0100"]) == 0
    out = tmp_path / "rep" / "letters"
    external = {p["address"] for p in case["notify"]["people"] if not p["internal"]}
    assert {p.stem for p in (out / "external").glob("*.eml")} == external
    sample = message_from_bytes(next((out / "external").glob("*.eml")).read_bytes(), policy=default)
    assert sample["X-Unsent"] == "1" and sample["To"] in external and not sample["From"]
    body = sample.get_content()
    victim = next(a["user"] for a in case["accounts"] if a["verdict"] == "confirmed")
    assert victim in body and "Northwind Dental" in body and "Dana, 555-0100" in body
    lure = set(case["clicks"][0]["also_received"])
    assert lure <= set(staff_recipients(case))
    notice = (out / "staff-notice.txt").read_text(encoding="utf-8")
    assert case["clicks"][0]["email"]["subject"] in notice
    summary = (out / "incident-summary.md").read_text(encoding="utf-8")
    assert case["case_sha256"] in summary and "not legal advice" in summary and "_Evidence:" in summary
    assert "It started when" in summary


def test_vendor_fraud_warns_the_imitated_partner_not_the_impostor(tmp_path: Path) -> None:
    case = _case(tmp_path, "vendor_fraud")
    parties = external_parties(case)
    assert [p["kind"] for p in parties] == ["imitated"]
    fake = case["money"]["lookalikes"][0]["domain"]
    assert parties[0]["imitator"] == fake and parties[0]["address"] is None
    files = write_letters(case, tmp_path / "letters")
    assert not any(fake in f for f in files)
    letter = next((tmp_path / "letters" / "external").glob("*.txt")).read_text(encoding="utf-8")
    assert fake in letter and "confirm your bank details" in letter


def test_clean_case_has_only_the_summary(tmp_path: Path) -> None:
    case = _case(tmp_path, "clean")
    files = write_letters(case, tmp_path / "letters")
    assert files == ["README.md", "incident-summary.md"]


def test_hostile_values_cannot_add_headers() -> None:
    raw = eml(["ok@example.com", "bad@x.com\r\nBcc: spy@evil.example"], "Hi\r\nBcc: spy@evil.example", "body")
    message = message_from_bytes(raw, policy=default)
    assert message["Bcc"] is None and message["To"] == "ok@example.com"
    assert "\n" not in message["Subject"]
