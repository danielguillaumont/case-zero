import importlib.util
import json
import zipfile
from pathlib import Path

from casezero.cli import main

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "release_files.py"


def _module():
    spec = importlib.util.spec_from_file_location("release_files", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_release_files_from_checksums(tmp_path):
    sums = {"case-zero.pyz": "a" * 64, "case-zero.exe": "b" * 64, "case_zero-10.0.0-py3-none-any.whl": "c" * 64}
    (tmp_path / "SHA256SUMS").write_text("".join(f"{d}  {n}\n" for n, d in sums.items()), encoding="utf-8")
    written = _module().write("10.0.0", tmp_path)
    assert [p.name for p in written] == ["sbom.cdx.json", "case-zero.rb", "winget.zip"]

    bom = json.loads((tmp_path / "sbom.cdx.json").read_text(encoding="utf-8"))
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6"
    assert bom["metadata"]["component"]["version"] == "10.0.0"
    assert {c["name"]: c["hashes"][0]["content"] for c in bom["components"]} == sums

    rb = (tmp_path / "case-zero.rb").read_text(encoding="utf-8")
    assert 'sha256 "' + "a" * 64 + '"' in rb and "releases/download/v10.0.0/case-zero.pyz" in rb
    assert 'depends_on "python@3.12"' in rb

    with zipfile.ZipFile(tmp_path / "winget.zip") as archive:
        names = archive.namelist()
        installer = archive.read(next(n for n in names if n.endswith(".installer.yaml"))).decode()
    assert all(n.startswith("manifests/d/DanielGuillaumont/CaseZero/10.0.0/") for n in names) and len(names) == 3
    assert "InstallerSha256: " + "B" * 64 in installer and "InstallerType: portable" in installer
    again = tmp_path / "again"
    again.mkdir()
    (again / "SHA256SUMS").write_bytes((tmp_path / "SHA256SUMS").read_bytes())
    _module().write("10.0.0", again)
    assert (again / "winget.zip").read_bytes() == (tmp_path / "winget.zip").read_bytes()  # reproducible


def test_version_command_says_how_it_was_built(capsys):
    assert main(["version"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("case-zero ") and "Detection pack:" in out


def test_the_browser_site_lists_its_pyodide_runtime_in_the_bill_of_materials(tmp_path):
    sums = {"case-zero.pyz": "a" * 64, "case-zero.exe": "b" * 64, "case_zero-17.0.0-py3-none-any.whl": "c" * 64,
            "case-zero-site.zip": "d" * 64}
    (tmp_path / "SHA256SUMS").write_text("".join(f"{d}  {n}\n" for n, d in sums.items()), encoding="utf-8")
    _module().write("17.0.0", tmp_path)
    bom = json.loads((tmp_path / "sbom.cdx.json").read_text(encoding="utf-8"))
    pinned = json.loads((SCRIPT.parents[2] / "site" / "package.json").read_text(encoding="utf-8"))["devDependencies"]["pyodide"]
    runtime = next(c for c in bom["components"] if c["name"] == "pyodide")
    assert runtime["version"] == pinned and runtime["purl"] == f"pkg:npm/pyodide@{pinned}"
    assert {"ref": "file:case-zero-site.zip", "dependsOn": ["pkg:npm/pyodide"]} in bom["dependencies"]
