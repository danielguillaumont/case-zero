"""Evidence coverage, the doctor command and ZIP input."""

import json
import shutil
import stat
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from casezero.cli import main
from casezero.evidence import MAX_RATIO, UnsafeArchiveError, extract, open_evidence
from casezero.synth import generate
from casezero.triage import TriageInput, run


def _incident(tmp_path: Path, scenario: str = "aitm", seed: int = 3):
    truth = generate(scenario, seed, tmp_path / "incident")
    return truth, tmp_path / "incident" / "evidence", tmp_path / "incident" / "ground_truth.json"


def _zip(folder: Path, archive: Path) -> Path:
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as bundle:
        for path in sorted(folder.rglob("*")):
            if path.is_file():
                bundle.write(path, path.relative_to(folder).as_posix())
    return archive


def _without(case):
    """The parts of a case that don't depend on where the evidence was read from."""
    return {k: case[k] for k in ("verdict", "accounts", "findings", "blast_radius", "coverage")}


def test_zip_triage_matches_folder_triage(tmp_path):
    _, evidence, context = _incident(tmp_path)
    archive = _zip(evidence, tmp_path / "evidence.zip")
    from_folder = run(TriageInput(evidence, ip_context=context))
    from_zip = run(TriageInput(archive, ip_context=context))
    assert _without(from_zip) == _without(from_folder)
    assert from_zip["scope"]["files"] == from_folder["scope"]["files"]


def test_zip_is_extracted_to_a_temporary_folder_that_is_removed(tmp_path):
    _, evidence, _ = _incident(tmp_path)
    archive = _zip(evidence, tmp_path / "evidence.zip")
    with open_evidence(archive) as root:
        assert root.is_dir() and any(root.rglob("*.json"))
        scratch = root.parent
    assert not scratch.exists()


@pytest.mark.parametrize("name", ["../escape.json", "/etc/escape.json", "a/../../escape.json", "C:/escape.json"])
def test_unsafe_paths_are_refused(tmp_path, name):
    archive = tmp_path / "bad.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr(name, "[]")
    with pytest.raises(UnsafeArchiveError, match="unsafe path"):
        extract(archive, tmp_path / "out")
    assert not (tmp_path / "escape.json").exists()


def test_zip_bomb_is_refused(tmp_path):
    archive = tmp_path / "bomb.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as bundle:
        bundle.writestr("logs/huge.json", b"\0" * (64 * 1024 * 1024))
    info = zipfile.ZipFile(archive).infolist()[0]
    assert info.file_size / info.compress_size > MAX_RATIO
    with pytest.raises(UnsafeArchiveError, match="expands"):
        extract(archive, tmp_path / "out")


def test_symlinks_in_archives_are_skipped(tmp_path):
    archive = tmp_path / "link.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        link = zipfile.ZipInfo("logs/link.json")
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        bundle.writestr(link, "/etc/passwd")
        bundle.writestr("logs/real.json", "[]")
    skipped = extract(archive, tmp_path / "out")
    assert skipped == ["logs/link.json: not a regular file"]
    assert not (tmp_path / "out" / "logs" / "link.json").exists()
    assert (tmp_path / "out" / "logs" / "real.json").exists()


def test_a_non_archive_file_is_rejected(tmp_path):
    bogus = tmp_path / "notes.txt"
    bogus.write_text("hello")
    with pytest.raises(NotADirectoryError):
        with open_evidence(bogus):
            pass


def test_complete_evidence_has_no_gaps_and_no_window_notes(tmp_path):
    _, evidence, context = _incident(tmp_path)
    case = run(TriageInput(evidence, ip_context=context))
    sources = case["coverage"]["sources"]
    assert sources["entra_signin"]["present"] and sources["ual"]["present"]
    assert sources["entra_signin"]["gaps"] == [] and sources["ual"]["gaps"] == []
    assert not [n for n in case["cannot_determine"] if n["topic"].startswith(("Gap in", "Attack may predate"))]


def _drop(path: Path, keep) -> None:
    records = json.loads(path.read_text(encoding="utf-8"))
    path.write_text(json.dumps([r for r in records if keep(r)]), encoding="utf-8")


def _stamp(record) -> datetime:
    text = record.get("createdDateTime") or record.get("CreationTime")
    return datetime.fromisoformat(text.rstrip("Z")).replace(tzinfo=timezone.utc)


def test_attack_at_the_start_of_the_export_is_flagged(tmp_path):
    truth, evidence, context = _incident(tmp_path)
    start = datetime.fromisoformat(truth["attack"]["start"].rstrip("Z")).replace(tzinfo=timezone.utc)
    cut = start - timedelta(hours=2)
    _drop(evidence / "SignInLogs" / "SignInLogs.json", lambda r: _stamp(r) >= cut)
    case = run(TriageInput(evidence, ip_context=context))
    topics = [n["topic"] for n in case["cannot_determine"]]
    assert "Attack may predate the Entra sign-in logs" in topics


def test_a_gap_next_to_the_attack_is_flagged(tmp_path):
    truth, evidence, context = _incident(tmp_path)
    start = datetime.fromisoformat(truth["attack"]["start"].rstrip("Z")).replace(tzinfo=timezone.utc)
    hole = (start - timedelta(days=3, hours=3), start - timedelta(hours=3))
    _drop(evidence / "UnifiedAuditLog" / "UAL.json", lambda r: not hole[0] <= _stamp(r) <= hole[1])
    case = run(TriageInput(evidence, ip_context=context))
    assert case["coverage"]["sources"]["ual"]["gaps"]
    assert any(n["topic"] == "Gap in the Unified Audit Log" for n in case["cannot_determine"])
    assert {c["status"] for c in case["coverage"]["checks"] if c["check"] == "Unified Audit Log"} == {"warn"}


def test_doctor_reports_and_sets_the_exit_code(tmp_path, capsys):
    _, evidence, _ = _incident(tmp_path)
    assert main(["doctor", str(evidence)]) == 0
    out = capsys.readouterr().out
    assert "[ok  ] Unified Audit Log" in out and "Mailbox reads" in out
    shutil.rmtree(evidence / "UnifiedAuditLog")
    assert main(["doctor", str(evidence)]) == 1
    out = capsys.readouterr().out
    assert "[MISS] Unified Audit Log" in out and "Inbox rule" in out  # names the checks it disables
    assert main(["doctor", str(tmp_path / "nope")]) == 2


def test_doctor_json_and_zip(tmp_path, capsys):
    _, evidence, _ = _incident(tmp_path)
    archive = _zip(evidence, tmp_path / "evidence.zip")
    assert main(["doctor", str(archive), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["coverage"]["fields"]["mail_items_accessed"] > 0


def test_report_shows_coverage(tmp_path):
    from casezero.report import render

    _, evidence, context = _incident(tmp_path)
    html = render(run(TriageInput(evidence, ip_context=context)))
    assert "What the evidence covers" in html and "Mailbox reads (MailItemsAccessed)" in html
