"""Build case-zero.pyz: one file that runs anywhere Python 3.12+ is installed.

Usage: python scripts/build_pyz.py [output path]
"""

import shutil
import sys
import tempfile
import zipapp
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    output = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "dist" / "case-zero.pyz"
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as staging:
        shutil.copytree(ROOT / "src" / "casezero", Path(staging) / "casezero",
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        zipapp.create_archive(staging, output, interpreter="/usr/bin/env python3", main="casezero.cli:main", compressed=True)
    print(f"Built {output} ({output.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
