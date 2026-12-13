"""Write the release's install and trust files from the built artifacts.

Usage: python scripts/release_files.py <version> <dist folder>

Reads SHA256SUMS in the dist folder and writes, next to it:

* sbom.cdx.json: a CycloneDX 1.6 software bill of materials. Case Zero has no
  runtime dependencies, so it lists the application and its release files.
* case-zero.rb: a Homebrew formula that installs the zipapp.
* winget.zip: winget manifests (version, installer, locale) for the Windows executable.

Standard library only, deterministic for a given version and set of hashes.
"""

from __future__ import annotations

import io
import json
import sys
import uuid
import zipfile
from pathlib import Path

REPO = "danielguillaumont/case-zero"
HOMEPAGE = f"https://github.com/{REPO}"
DESCRIPTION = "Offline first responder for business email compromise on Microsoft 365, Google Workspace and Okta."
WINGET_ID = "DanielGuillaumont.CaseZero"
MANIFEST_VERSION = "1.10.0"


def read_sums(dist: Path) -> dict[str, str]:
    sums = {}
    for line in (dist / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        if line.strip():
            digest, name = line.split(maxsplit=1)
            sums[name.lstrip("*")] = digest
    return sums


def download(version: str, name: str) -> str:
    return f"{HOMEPAGE}/releases/download/v{version}/{name}"


def sbom(version: str, sums: dict[str, str]) -> dict:
    purl = f"pkg:github/{REPO}@v{version}"
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, purl)}",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application", "bom-ref": "case-zero", "name": "case-zero", "version": version,
                "description": DESCRIPTION, "licenses": [{"license": {"id": "MIT"}}], "purl": purl,
                "externalReferences": [{"type": "vcs", "url": HOMEPAGE}, {"type": "distribution", "url": f"{HOMEPAGE}/releases/tag/v{version}"}],
            },
            "tools": {"components": [{"type": "application", "name": "case-zero release_files.py", "version": version}]},
        },
        "components": [
            {"type": "file", "bom-ref": f"file:{name}", "name": name, "version": version,
             "hashes": [{"alg": "SHA-256", "content": digest}],
             "externalReferences": [{"type": "distribution", "url": download(version, name)}]}
            for name, digest in sorted(sums.items())
        ] + _site_components(sums),
        "dependencies": [{"ref": "case-zero", "dependsOn": []}]
        + ([{"ref": "file:case-zero-site.zip", "dependsOn": ["pkg:npm/pyodide"]}] if _site_components(sums) else []),
    }


def _site_components(sums: dict[str, str]) -> list[dict]:
    """The browser site bundles the Pyodide runtime, the only third-party code any download carries."""
    package = Path(__file__).resolve().parents[2] / "site" / "package.json"
    if "case-zero-site.zip" not in sums or not package.exists():
        return []
    pinned = json.loads(package.read_text(encoding="utf-8"))["devDependencies"]["pyodide"]
    return [{"type": "library", "bom-ref": "pkg:npm/pyodide", "name": "pyodide", "version": pinned,
             "licenses": [{"license": {"id": "MPL-2.0"}}], "purl": f"pkg:npm/pyodide@{pinned}"}]


def formula(version: str, sums: dict[str, str]) -> str:
    return f'''class CaseZero < Formula
  desc "{DESCRIPTION.rstrip('.')}"
  homepage "{HOMEPAGE}"
  url "{download(version, "case-zero.pyz")}"
  sha256 "{sums["case-zero.pyz"]}"
  license "MIT"

  depends_on "python@3.12"

  def install
    libexec.install "case-zero.pyz"
    (bin/"case-zero").write <<~EOS
      #!/bin/bash
      exec "#{{Formula["python@3.12"].opt_bin}}/python3.12" "#{{libexec}}/case-zero.pyz" "$@"
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{{bin}}/case-zero --version")
  end
end
'''


def winget(version: str, sums: dict[str, str]) -> dict[str, str]:
    header = "# yaml-language-server: $schema=https://aka.ms/winget-manifest.{kind}.{v}.schema.json\n"
    common = f"PackageIdentifier: {WINGET_ID}\nPackageVersion: {version}\n"
    return {
        f"{WINGET_ID}.yaml": header.format(kind="version", v=MANIFEST_VERSION) + common
        + f"DefaultLocale: en-US\nManifestType: version\nManifestVersion: {MANIFEST_VERSION}\n",
        f"{WINGET_ID}.installer.yaml": header.format(kind="installer", v=MANIFEST_VERSION) + common
        + "InstallerType: portable\nCommands:\n- case-zero\nInstallers:\n- Architecture: x64\n"
        + f"  InstallerUrl: {download(version, 'case-zero.exe')}\n  InstallerSha256: {sums['case-zero.exe'].upper()}\n"
        + f"ManifestType: installer\nManifestVersion: {MANIFEST_VERSION}\n",
        f"{WINGET_ID}.locale.en-US.yaml": header.format(kind="defaultLocale", v=MANIFEST_VERSION) + common
        + "PackageLocale: en-US\nPublisher: Daniel Guillaumont\nPackageName: Case Zero\nLicense: MIT\n"
        + f"PackageUrl: {HOMEPAGE}\nShortDescription: {DESCRIPTION}\n"
        + f"ReleaseNotesUrl: {HOMEPAGE}/releases/tag/v{version}\n"
        + "Tags:\n- incident-response\n- business-email-compromise\n- microsoft-365\n- forensics\n"
        + f"ManifestType: defaultLocale\nManifestVersion: {MANIFEST_VERSION}\n",
    }


def write(version: str, dist: Path) -> list[Path]:
    sums = read_sums(dist)
    for needed in ("case-zero.pyz", "case-zero.exe"):
        if needed not in sums:
            raise SystemExit(f"SHA256SUMS has no {needed}")
    out = [dist / "sbom.cdx.json", dist / "case-zero.rb", dist / "winget.zip"]
    out[0].write_text(json.dumps(sbom(version, sums), indent=2) + "\n", encoding="utf-8")
    out[1].write_text(formula(version, sums), encoding="utf-8")
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        folder = f"manifests/d/DanielGuillaumont/CaseZero/{version}"
        for name, text in winget(version, sums).items():
            info = zipfile.ZipInfo(f"{folder}/{name}", date_time=(2026, 1, 1, 0, 0, 0))
            archive.writestr(info, text)
    out[2].write_bytes(buffer.getvalue())
    return out


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    for path in write(sys.argv[1].lstrip("v"), Path(sys.argv[2])):
        print(f"Wrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
