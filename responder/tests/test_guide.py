"""Guided mode: scripted answers, no browser, no network."""

from __future__ import annotations

from pathlib import Path

import pytest

from casezero.cli import main
from casezero.guide import Guide
from casezero.synth import generate


class Script:
    def __init__(self, answers: list[str]) -> None:
        self.answers = list(answers)
        self.asked: list[str] = []
        self.lines: list[str] = []
        self.opened: list[str] = []

    def ask(self, prompt: str) -> str:
        self.asked.append(prompt)
        return self.answers.pop(0) if self.answers else ""

    def say(self, line: str) -> None:
        self.lines.append(line)

    def guide(self, yes: bool = False) -> Guide:
        return Guide(ask=self.ask, say=self.say, open_page=self.opened.append, yes=yes)

    @property
    def text(self) -> str:
        return "\n".join(self.lines)


def test_demo_runs_every_step_and_opens_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    script = Script(["demo", "y", "y"])
    assert script.guide().run(out=str(tmp_path / "rep")) == 0
    for number in range(1, 6):
        assert f"Step {number}." in script.text
    assert "Compromised" in script.text
    assert "case-zero verify" in script.text
    assert (tmp_path / "rep" / "report.html").exists()
    assert (tmp_path / "rep" / "hunting.md").exists()
    assert script.opened and script.opened[0].startswith("file://")


def test_missing_path_stops_with_2(tmp_path: Path) -> None:
    script = Script([str(tmp_path / "nope")])
    assert script.guide().run(out=str(tmp_path / "rep")) == 2
    assert "doesn't exist" in script.text


def test_no_answer_points_to_collect(tmp_path: Path) -> None:
    script = Script([""])
    assert script.guide().run(out=str(tmp_path / "rep")) == 2
    assert "case-zero collect" in script.text


def test_declining_past_missing_logs_stops_with_1(tmp_path: Path) -> None:
    generate("aitm", 3, tmp_path / "case")
    evidence = tmp_path / "case" / "evidence"
    for path in evidence.rglob("*"):
        if path.is_file() and "signin" in path.name.lower():
            path.unlink()
    script = Script(["n"])
    assert script.guide().run(str(evidence), out=str(tmp_path / "rep")) == 1
    assert "MISSING" in script.text
    assert not (tmp_path / "rep").exists()


def test_yes_mode_never_asks_or_opens(tmp_path: Path) -> None:
    generate("aitm", 3, tmp_path / "case")
    script = Script([])
    assert script.guide(yes=True).run(str(tmp_path / "case" / "evidence"), out=str(tmp_path / "rep")) == 0
    assert script.asked == [] and script.opened == []


def test_cli_guide_demo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(["guide", "demo", "--yes", "--out", "rep"]) == 0
    out = capsys.readouterr().out
    assert "Step 5. Do these next" in out
    assert (tmp_path / "rep" / "case.json").exists()
