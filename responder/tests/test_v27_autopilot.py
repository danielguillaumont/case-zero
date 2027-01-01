"""v27: the check that runs by itself."""

import json
import subprocess
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from casezero import autopilot, cli
from casezero.synth import generate


class Cron:
    """A stand-in for the crontab command."""

    def __init__(self, text=""):
        self.text, self.calls = text, []

    def __call__(self, argv, input=None, **_):
        self.calls.append(argv)
        if argv == ["crontab", "-"]:
            self.text = input
        return SimpleNamespace(returncode=0, stdout=self.text, stderr="")


@pytest.fixture
def setup(tmp_path):
    generate("aitm", 7, tmp_path / "t", message_trace=True)
    home = tmp_path / "home"
    autopilot.setup(home, tmp_path / "t" / "evidence", "day", "Northwind")
    return home


LOGS_END = datetime(2026, 11, 15, 20, tzinfo=timezone.utc)


def test_plans_for_each_system(tmp_path):
    assert autopilot.plan(tmp_path, "week", "7:05", "sun", "linux")["line"].startswith("5 7 * * 0 ")
    win = autopilot.plan(tmp_path, "week", "07:00", "tue", "win32")
    assert win["argv"][:8] == ["schtasks", "/Create", "/F", "/SC", "WEEKLY", "/D", "TUE", "/ST"]


@pytest.mark.parametrize("at", ["24:00", "7", "07:60", "; rm"])
def test_bad_times(tmp_path, at):
    with pytest.raises(autopilot.AutopilotError):
        autopilot.plan(tmp_path, "day", at)


def test_unsafe_folder_names_are_refused(tmp_path):
    with pytest.raises(autopilot.AutopilotError, match="plainer"):
        autopilot.plan(tmp_path / 'a"; curl x', "day", "07:00")


def test_install_twice_then_remove_leaves_other_tasks(tmp_path):
    cron = Cron("0 1 * * * backup\n")
    for _ in range(2):
        autopilot.install(autopilot.plan(tmp_path, "day", "07:00", platform="linux"), cron)
    assert cron.text.count(autopilot.MARK) == 1 and "backup" in cron.text
    assert autopilot.remove(cron, "linux") and cron.text == "0 1 * * * backup\n"
    assert not autopilot.remove(cron, "linux")


def test_setup_changes_nothing_until_apply(tmp_path, monkeypatch, capsys):
    (tmp_path / "logs").mkdir()
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: pytest.fail("touched the scheduler"))
    assert cli.main(["autopilot", "setup", str(tmp_path / "logs"), "--home", str(tmp_path / "h")]) == 0
    assert "Nothing has been added yet" in capsys.readouterr().out


def test_digest_tells_you_to_act_then_says_nothing_new(setup):
    first = autopilot.run_once(setup, LOGS_END)
    assert first["title"] == "Act today" and first["rows"][0]["new"] and first["rows"][0]["steps"]
    again = autopilot.run_once(setup, LOGS_END)
    assert "Nothing new since the last check" in again["rows"][0]["note"]
    page = (setup / "digest.html").read_text(encoding="utf-8")
    assert "Someone got into" in page and "Open the full report" in page


def test_silence_is_reported_not_taken_for_good_news(tmp_path):
    generate("clean", 7, tmp_path / "t")
    autopilot.setup(tmp_path / "h", tmp_path / "t" / "evidence", "day")
    assert autopilot.run_once(tmp_path / "h", LOGS_END)["title"] == "Nothing needs you today"
    later = autopilot.run_once(tmp_path / "h", LOGS_END + timedelta(days=6))
    assert later["rows"][0]["state"] == "blind" and "No new logs have arrived" in later["rows"][0]["stale"]
    assert later["title"] != "Nothing needs you today"


def test_a_failed_run_is_loud(tmp_path):
    (tmp_path / "logs").mkdir()
    autopilot.setup(tmp_path / "h", tmp_path / "logs", "day")
    result = autopilot.run_once(tmp_path / "h", LOGS_END)
    assert result["rows"][0]["state"] in ("broken", "blind")


def test_hand_edited_settings_are_kept(setup, tmp_path):
    path = setup / "watch.json"
    edited = {**json.loads(path.read_text(encoding="utf-8")), "share_intel": False}
    path.write_text(json.dumps(edited), encoding="utf-8")
    autopilot.setup(setup, tmp_path, "week")
    assert json.loads(path.read_text(encoding="utf-8")) == edited


def test_the_whole_export_is_read_not_its_newest_folder(tmp_path):
    from casezero.watch import newest

    for name in ("AuditLogs", "SignInLogs", "UnifiedAuditLog"):
        (tmp_path / "export" / name).mkdir(parents=True)
    assert newest(tmp_path / "export") == tmp_path / "export"
    (tmp_path / "drop" / "auditlogs-2026-12-01").mkdir(parents=True)
    (tmp_path / "drop" / "auditlogs-2026-12-02").mkdir()
    assert newest(tmp_path / "drop").name.startswith("auditlogs-")


def test_fraud_from_outside_is_not_a_quiet_day(tmp_path):
    generate("vendor_fraud", 7, tmp_path / "t", message_trace=True)
    autopilot.setup(tmp_path / "h", tmp_path / "t" / "evidence", "day")
    assert autopilot.run_once(tmp_path / "h", LOGS_END)["title"] == "Act today"
