"""Build case-zero.pyz: one file that runs anywhere Python 3.12+ is installed.

Usage: python scripts/build_pyz.py [output path]

The build is reproducible: entries are sorted, timestamps are fixed (to
SOURCE_DATE_EPOCH when set, otherwise 1980-01-01) and permissions are the
same for every file, so anyone can rebuild a release from its tag and get the
same SHA-256 as the published download.
"""

import os
import sys
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SHEBANG = b"#!/usr/bin/env python3\n"
MAIN = ("# -*- coding: utf-8 -*-\nimport casezero.cli\n\n"
        "if __name__ == \"__main__\":  # worker processes import this too; only the parent runs the CLI\n"
        "    raise SystemExit(casezero.cli.main())\n")


def _stamp() -> tuple[int, int, int, int, int, int]:
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch is None:
        return (1980, 1, 1, 0, 0, 0)
    moment = time.gmtime(max(int(epoch), 315532800))  # zip cannot store dates before 1980
    return moment[:6]


def _entry(name: str, stamp) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name, date_time=stamp)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o100644 << 16
    info.create_system = 3  # unix, whatever system builds it
    return info


def build(output: Path) -> None:
    source = ROOT / "src" / "casezero"
    files = sorted(p for p in source.rglob("*") if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc")
    stamp = _stamp()
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("wb") as handle:
        handle.write(SHEBANG)
        with zipfile.ZipFile(handle, "w") as archive:
            archive.writestr(_entry("__main__.py", stamp), MAIN, compresslevel=9)
            for path in files:
                name = "casezero/" + path.relative_to(source).as_posix()
                archive.writestr(_entry(name, stamp), path.read_bytes(), compresslevel=9)
    output.chmod(0o755)


def main() -> int:
    output = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "dist" / "case-zero.pyz"
    build(output)
    print(f"Built {output} ({output.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
