"""Watch mode: quiet when nothing changes, loud only when it gets worse."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from casezero.cli import main
from casezero.synth import generate
from casezero.watch import WatchError, alerts, load, newest, payload, run_once


def _write(path: Path, data: dict) -> Path:
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _drop(tmp_path: Path, scenario: str, seed: int, name: str) -> Path:
    generate(scenario, seed, tmp_path / "gen" / name, message_trace=True, snapshot=True)
    drop = tmp_path / "drops" / "acme" / name
    shutil.copytree(tmp_path / "gen" / name / "evidence", drop)
    return drop


def test_config_validation(tmp_path: Path, monkeypatch) -> None:
    with pytest.raises(WatchError, match="No tenants"):
        load(_write(tmp_path / "w.json", {"tenants": []}))
    with pytest.raises(WatchError, match="either"):
        load(_write(tmp_path / "w.json", {"tenants": [{"name": "a"}]}))
    with pytest.raises(WatchError, match="Microsoft 365"):
        load(_write(tmp_path / "w.json", {"tenants": [{"name": "a", "collect": {"platform": "microsoft365"}}]}))
    with pytest.raises(WatchError, match="https"):
        load(_write(tmp_path / "w.json", {"tenants": [{"name": "a", "evidence": "x"}], "webhook": {"url": "http://x"}}))
    with pytest.raises(WatchError, match="Set HOOK"):
        load(_write(tmp_path / "w.json", {"tenants": [{"name": "a", "evidence": "x"}], "webhook": {"url_env": "HOOK"}}))
    monkeypatch.setenv("HOOK", "https://hooks.example/abc")
    config = load(_write(tmp_path / "w.json", {"state": "st", "tenants": [{"name": "a", "evidence": "x"}],
                                               "webhook": {"url_env": "HOOK", "format": "teams"}}))
    assert config.webhook["url"] == "https://hooks.example/abc" and config.state == tmp_path / "st"
    assert config.tenants[0].evidence == tmp_path / "x"


def test_newest_export_in_a_drop_folder(tmp_path: Path) -> None:
    import os

    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    os.utime(tmp_path / "a", (1, 1))
    os.utime(tmp_path / "b", (2, 2))
    assert newest(tmp_path) == tmp_path / "b"
    (tmp_path / "log.json").write_text("[]", encoding="utf-8")
    assert newest(tmp_path) == tmp_path


def test_first_pass_alerts_then_unchanged_then_worse(tmp_path: Path) -> None:
    import os

    clean = _drop(tmp_path, "clean", 4, "monday")
    posted: list[tuple[str, dict]] = []

    def post(url: str, body: bytes, headers: dict) -> int:
        posted.append((url, json.loads(body)))
        return 200

    config = load(_write(tmp_path / "watch.json", {
        "state": "state", "tenants": [{"name": "Acme Dental", "evidence": "drops/acme"}],
        "webhook": {"url": "https://hooks.example/x", "format": "json"}}))
    first = run_once(config, post=post, stamp="20261113T080000Z")
    assert first["tenants"][0]["result"] == "quiet" and not posted

    second = run_once(config, post=post, stamp="20261113T090000Z")
    assert second["tenants"][0]["result"] == "unchanged"

    attacked = _drop(tmp_path, "aitm", 4, "tuesday")
    os.utime(clean, (1, 1))
    third = run_once(config, post=post, stamp="20261113T100000Z")
    row = third["tenants"][0]
    assert row["result"] == "alert" and {a["kind"] for a in row["alerts"]} >= {"account", "foothold"}
    assert attacked.name in Path(json.loads((tmp_path / "state" / "Acme_Dental" / "status.json").read_text())["evidence"]).name
    url, body = posted[-1]
    assert url == "https://hooks.example/x" and body["tenant"] == "Acme Dental" and body["counts"]["account"] >= 1
    # Without include_accounts the webhook carries no account names.
    assert "@" not in json.dumps(body)
    log = (tmp_path / "state" / "alerts.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(log) == 1 and "@" in log[0]
    assert (tmp_path / "state" / "Acme_Dental" / "cases" / "20261113T100000Z" / "report.html").is_file()


def test_same_compromise_twice_is_not_a_new_alert(tmp_path: Path) -> None:
    generate("aitm", 6, tmp_path / "g", message_trace=True, snapshot=True)
    from casezero.triage import TriageInput, run

    case = run(TriageInput(evidence=tmp_path / "g" / "evidence"))
    assert alerts(None, case)
    assert alerts(case, case) == []


def test_payload_shapes() -> None:
    case = {"verdict": "confirmed", "verdict_text": "Compromised (confirmed)", "case_sha256": "abc"}
    found = [{"kind": "account", "text": "jo@x.example: compromised (confirmed)"}]
    slack = payload("slack", "Acme", case, found, Path("/s/c"), include_accounts=False)
    assert "1 account(s) newly compromised or worse" in slack["text"] and "jo@" not in slack["text"]
    teams = payload("teams", "Acme", case, found, Path("/s/c"), include_accounts=True)
    assert teams["attachments"][0]["content"]["type"] == "AdaptiveCard" and "jo@" in json.dumps(teams)


def test_failed_tenant_does_not_stop_others(tmp_path: Path) -> None:
    _drop(tmp_path, "clean", 2, "one")
    config = load(_write(tmp_path / "w.json", {"state": "s", "tenants": [
        {"name": "missing", "evidence": "nowhere"}, {"name": "acme", "evidence": "drops/acme"}]}))
    summary = run_once(config, stamp="20261113T080000Z")
    assert [r["result"] for r in summary["tenants"]] == ["failed", "quiet"] and summary["failed"] == 1


def test_cli(tmp_path: Path, capsys) -> None:
    _drop(tmp_path, "clean", 3, "one")
    watch = _write(tmp_path / "w.json", {"state": "s", "tenants": [{"name": "acme", "evidence": "drops/acme"}]})
    assert main(["watch", str(watch)]) == 0
    assert main(["watch", str(watch), "--schedule", "30"]) == 0
    out = capsys.readouterr().out
    assert "schtasks /Create /SC MINUTE /MO 30" in out and "*/30 * * * *" in out
    assert main(["watch", str(tmp_path / "nope.json")]) == 2
