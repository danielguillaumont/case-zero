"""The zipapp is reproducible and keeps the CLI's exit codes."""

import hashlib
import importlib.util
import os
import subprocess
import sys
import zipfile
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "build_pyz.py"


def _build(out: Path, epoch: str | None = None) -> str:
    env = {**os.environ}
    env.pop("SOURCE_DATE_EPOCH", None)
    if epoch:
        env["SOURCE_DATE_EPOCH"] = epoch
    subprocess.run([sys.executable, str(SCRIPT), str(out)], check=True, env=env, capture_output=True)
    return hashlib.sha256(out.read_bytes()).hexdigest()


def test_pyz_is_byte_for_byte_reproducible(tmp_path):
    assert _build(tmp_path / "a.pyz") == _build(tmp_path / "b.pyz")
    assert _build(tmp_path / "c.pyz", "1765584000") == _build(tmp_path / "d.pyz", "1765584000")
    with zipfile.ZipFile(tmp_path / "c.pyz") as archive:
        names = archive.namelist()
        assert names[0] == "__main__.py" and names[1:] == sorted(names[1:])
        assert {info.date_time for info in archive.infolist()} == {(2025, 12, 13, 0, 0, 0)}
        assert not any("__pycache__" in name for name in names)


def test_pyz_returns_the_cli_exit_code(tmp_path):
    _build(tmp_path / "case-zero.pyz")
    result = subprocess.run([sys.executable, str(tmp_path / "case-zero.pyz"), "triage", str(tmp_path / "missing")],
                            capture_output=True, text=True)
    assert result.returncode == 2
    assert "error:" in result.stderr
