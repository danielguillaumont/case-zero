"""Chain of custody: hashes, tamper detection and SSH signatures."""

from __future__ import annotations

import json
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest

from casezero.cli import main
from casezero.custody import CustodyError, build, sign, verify
from casezero.synth import generate


@pytest.fixture()
def case(tmp_path: Path) -> tuple[Path, Path]:
    generate("aitm", 3, tmp_path / "gen")
    evidence = tmp_path / "gen" / "evidence"
    assert main(["triage", str(evidence), "--out", str(tmp_path / "rep")]) in (0, 1)
    return tmp_path / "rep", evidence


def test_bundle_records_and_rechecks_everything(case) -> None:
    folder, evidence = case
    custody = build(folder, evidence, operator="Dana Analyst")
    assert custody["evidence_intact"] is True and custody["operator"] == "Dana Analyst"
    assert {f["status"] for f in custody["evidence"]["files"]} == {"matches"}
    assert {o["path"] for o in custody["outputs"]} >= {"case.json", "report.html", "counterparties.csv"}
    assert verify(folder, evidence)["ok"]


def test_tampering_is_caught(case) -> None:
    folder, evidence = case
    build(folder, evidence)
    report = folder / "report.html"
    report.write_text(report.read_text(encoding="utf-8") + "<!-- edited -->", encoding="utf-8")
    (folder / "notes.txt").write_text("added", encoding="utf-8")
    log = next(evidence.rglob("SignInLogs.json"))
    log.write_text(log.read_text(encoding="utf-8").replace("Office", "0ffice", 1), encoding="utf-8")
    result = verify(folder, evidence)
    statuses = {c["item"]: c["status"] for c in result["checks"]}
    assert not result["ok"]
    assert statuses["report.html"] == "changed" and statuses["notes.txt"] == "added after bundling"
    assert any(item.startswith("evidence ") and status == "changed since triage" for item, status in statuses.items())


def test_zip_evidence_is_hashed_as_a_container(case, tmp_path: Path) -> None:
    folder, evidence = case
    archive = tmp_path / "evidence.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        for path in evidence.rglob("*"):
            if path.is_file():
                zf.write(path, path.relative_to(evidence).as_posix())
    custody = build(folder, archive)
    assert custody["evidence"]["container"]["name"] == "evidence.zip" and custody["evidence_intact"]


def test_without_case_json_it_refuses(tmp_path: Path) -> None:
    with pytest.raises(CustodyError, match="case.json"):
        build(tmp_path)


@pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="needs OpenSSH")
def test_ssh_signature_round_trip(case, tmp_path: Path) -> None:
    folder, evidence = case
    key = tmp_path / "id_ed25519"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    assert main(["bundle", str(folder), "--evidence", str(evidence), "--operator", "Dana", "--sign-key", str(key)]) == 0
    result = verify(folder, evidence)
    assert result["ok"] and result["signed"]
    custody = folder / "custody.json"
    data = json.loads(custody.read_text(encoding="utf-8"))
    data["verdict"] = "No evidence of compromise"
    custody.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    forged = verify(folder)
    assert not forged["ok"] and forged["signed"] is False
    assert main(["bundle", str(folder), "--verify"]) == 1
