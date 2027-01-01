"""The first minute: a double-clicked download, the help text, and checking a whole folder of mail."""

import json
import mailbox
import sys

import pytest

from casezero import cli
from casezero.mailcheck import CAUTION, CLEAR, DANGER, check_many, many_report

FRAUD = b"From: Boss <boss.ceo@gmail.com>\nSubject: Task\n\nBuy five gift cards today and send me the codes.\n"
PLAIN = b"From: Sam <sam@work.example>\nSubject: Lunch\n\nAre you free for lunch?\n"


class Keyboard:
    def __init__(self, person):
        self.person = person

    def isatty(self):
        return self.person


def test_double_clicking_the_download_opens_the_app(monkeypatch):
    seen = {}
    monkeypatch.setattr(sys, "argv", ["case-zero"])
    monkeypatch.setattr(sys, "stdin", Keyboard(True))
    monkeypatch.setattr(cli, "_cmd_app", lambda args: seen.update(vars(args)) or 0)
    assert cli.main() == 0
    assert seen["command"] == "app" and not seen["no_browser"]


@pytest.mark.parametrize("stdin", [Keyboard(False), None])
def test_a_script_gets_the_list_of_commands_instead(monkeypatch, capsys, stdin):
    monkeypatch.setattr(sys, "argv", ["case-zero"])
    monkeypatch.setattr(sys, "stdin", stdin)
    with pytest.raises(SystemExit) as stop:
        cli.main()
    assert stop.value.code == 0
    assert "start here:" in capsys.readouterr().out


def test_a_folder_of_mail(tmp_path, capsys):
    (tmp_path / "sub").mkdir()
    (tmp_path / "a.eml").write_bytes(PLAIN)
    (tmp_path / "sub" / "b.EML").write_bytes(FRAUD)
    (tmp_path / "old.eml").write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
    (tmp_path / "notes.txt").write_text("not mail")
    assert cli.main(["email", str(tmp_path)]) == 2
    out = capsys.readouterr().out
    assert "2 emails checked" in out and "questioned 1 of 2 (50%)" in out and "1 could not be read" in out
    assert cli.main(["email", str(tmp_path), "--json"]) == 2
    assert json.loads(capsys.readouterr().out)["counts"] == {DANGER: 1, CAUTION: 0, CLEAR: 1}


def test_an_mbox_from_gmail(tmp_path):
    box = mailbox.mbox(tmp_path / "Spam.mbox")
    for raw in (PLAIN, FRAUD, FRAUD.replace(b"Task", b"Hi\x1b[31m")):
        box.add(raw)
    box.close()
    result = check_many(tmp_path / "Spam.mbox")
    assert result["counts"][DANGER] == 2 and result["messages"][0]["verdict"] == DANGER
    assert "\x1b" not in many_report(result)


def test_an_empty_folder_says_so(tmp_path, capsys):
    assert cli.main(["email", str(tmp_path)]) == 1
    assert "No emails in" in capsys.readouterr().err
