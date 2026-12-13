"""The case journal: append-only, hash-chained, and pinned by the custody bundle."""
import json
from datetime import datetime, timezone

import pytest

from casezero.cli import main
from casezero.custody import build, verify as verify_bundle
from casezero.journal import JOURNAL, JournalError, add, merge, verify

T = datetime(2026, 12, 13, 9, 0, tzinfo=timezone.utc)


@pytest.fixture
def folder(tmp_path):
    (tmp_path / "case.json").write_text(json.dumps({"case_sha256": "a" * 64}), encoding="utf-8")
    return tmp_path


def test_entries_chain_and_verify(folder):
    first = add(folder, "Reset password for avery", "Dana", "action", now=T)
    second = add(folder, "Told the CFO", "Sam", "handoff", now=T)
    assert first["seq"] == 1 and second["seq"] == 2 and second["prev"] == first["hash"]
    state = verify(folder)
    assert state["ok"] and len(state["entries"]) == 2 and state["head"] == second["hash"]


def test_control_characters_are_flattened(folder):
    entry = add(folder, "line one\nFAKE 2 entry\x1b[31m", "Dana\r\n", now=T)
    assert "\n" not in entry["text"] and "\x1b" not in entry["text"] and "\r" not in entry["text"] and entry["by"] == "Dana"
    assert verify(folder)["ok"]


@pytest.mark.parametrize("tamper, reason", [
    (lambda lines: [lines[0].replace("Reset", "Ignored")] + lines[1:], "chain"),
    (lambda lines: lines[1:], "sequence"),
    (lambda lines: [lines[1], lines[0], lines[2]], "sequence"),
    (lambda lines: lines[:1] + lines[2:], "sequence"),
    (lambda lines: lines[:2] + [lines[2].replace('"seq":3', '"seq": 3')], "canonical"),
    (lambda lines: lines[:2] + ["not json"], "JSON"),
])
def test_any_edit_is_named(folder, tamper, reason):
    for text in ("Reset password", "Revoked sessions", "Closed"):
        add(folder, text, "Dana", now=T)
    path = folder / JOURNAL
    lines = path.read_bytes().decode("utf-8").split("\n")[:-1]
    path.write_bytes(("\n".join(tamper(lines)) + "\n").encode("utf-8"))  # LF on every platform, as the journal writes
    state = verify(folder)
    assert not state["ok"] and reason in state["broken"]["reason"]
    with pytest.raises(JournalError, match="broken"):
        add(folder, "more", "Dana")


def test_truncated_file_is_broken(folder):
    add(folder, "one", "Dana", now=T)
    path = folder / JOURNAL
    path.write_bytes(path.read_bytes()[:-5])
    assert not verify(folder)["ok"]


def test_entries_need_text_author_and_known_kind(folder):
    with pytest.raises(JournalError):
        add(folder, "  ", "Dana")
    with pytest.raises(JournalError):
        add(folder, "x", "")
    with pytest.raises(JournalError):
        add(folder, "x", "Dana", "delete")


def test_bundle_pins_the_journal_head(folder):
    add(folder, "Reset password", "Dana", now=T)
    (folder / "case.json").write_text(json.dumps({"case_sha256": "a" * 64, "verdict_text": "x",
                                                  "tool": {"version": "15", "detection_pack": "p"},
                                                  "scope": {"files": [], "evidence_root": "e"}}), encoding="utf-8")
    custody = build(folder)
    assert custody["journal"]["entries"] == 1 and custody["journal"]["head"]
    assert verify_bundle(folder)["ok"]
    add(folder, "Later step", "Dana", now=T)
    checks = {c["item"]: c["status"] for c in verify_bundle(folder)["checks"]}
    assert checks["journal chain"] == "has entries after bundling"


def test_cli(folder, capsys):
    assert main(["journal", "add", str(folder), "Revoked", "all", "sessions", "--by", "Dana", "--kind", "action"]) == 0
    assert main(["journal", "show", str(folder)]) == 0
    out = capsys.readouterr().out
    assert "Revoked all sessions" in out and "Journal intact: 1 entry" in out
    (folder / JOURNAL).write_text("garbage\n", encoding="utf-8")
    assert main(["journal", "verify", str(folder)]) == 1
    assert main(["journal", "add", str(folder), "x", "--by", "D"]) == 2


def test_two_analysts_merge_without_losing_either(folder, tmp_path_factory):
    add(folder, "Triage started", "Dana", now=T)
    other = tmp_path_factory.mktemp("copy")
    (other / "case.json").write_bytes((folder / "case.json").read_bytes())
    (other / JOURNAL).write_bytes((folder / JOURNAL).read_bytes())
    add(folder, "Reset password", "Dana", "action", now=T)
    add(other, "Called the bank", "Sam", "action", now=T)
    add(other, "Bank froze the wire", "Sam", "evidence", now=T)
    result = merge(folder, other)
    assert result == {"shared": 1, "added": 2, "entries": 4}
    state = verify(folder)
    assert state["ok"] and [e["text"] for e in state["entries"]] == [
        "Triage started", "Reset password", "Called the bank", "Bank froze the wire"]
    assert state["entries"][2]["merged_from"]["seq"] == 2 and state["entries"][2]["by"] == "Sam"
    assert merge(folder, other)["added"] == 0  # merging twice adds nothing


def test_merge_refuses_a_broken_copy(folder, tmp_path_factory):
    add(folder, "one", "Dana", now=T)
    other = tmp_path_factory.mktemp("bad")
    (other / "case.json").write_bytes((folder / "case.json").read_bytes())
    (other / JOURNAL).write_text("garbage\n", encoding="utf-8")
    with pytest.raises(JournalError, match="other journal is broken"):
        merge(folder, other)
