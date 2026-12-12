"""Open an evidence folder or ZIP archive.

Extractor-Suite and Purview hand evidence over as ZIP files. ``open_evidence``
accepts either a folder or a ``.zip`` and yields a folder to ingest. Archives
are extracted into a private temporary folder under strict limits, because
evidence comes from a compromised tenant and may have been tampered with:

* entry paths that are absolute or climb out with ``..`` are refused;
* symlinks and other special entries are skipped;
* entry count, total size and per-entry compression ratio are capped, so a
  zip bomb stops early instead of filling the disk.
"""

from __future__ import annotations

import contextlib
import shutil
import stat
import tempfile
import zipfile
from collections.abc import Iterator
from pathlib import Path, PurePosixPath

from casezero.reader import InputLimitError

MAX_ENTRIES = 10_000
MAX_TOTAL_BYTES = 8 * 1024**3
MAX_RATIO = 250  # uncompressed / compressed; JSON logs compress about 10-30x
CHUNK = 1024 * 1024


class UnsafeArchiveError(InputLimitError):
    """The archive tries to write outside its folder or exceeds a limit."""


def _safe_name(name: str) -> PurePosixPath | None:
    path = PurePosixPath(name.replace("\\", "/"))
    if path.is_absolute() or not path.parts or any(part in ("..", "") for part in path.parts):
        return None
    if ":" in path.parts[0]:  # C:/... from a Windows-built archive
        return None
    return path


def extract(archive: Path, target: Path) -> list[str]:
    """Extract ``archive`` into ``target``; return the names that were skipped, with reasons."""
    skipped: list[str] = []
    total = 0
    with zipfile.ZipFile(archive) as bundle:
        entries = bundle.infolist()
        if len(entries) > MAX_ENTRIES:
            raise UnsafeArchiveError(f"{archive.name} has {len(entries)} entries; the limit is {MAX_ENTRIES}.")
        for info in entries:
            if info.is_dir():
                continue
            kind = stat.S_IFMT(info.external_attr >> 16)  # 0 when the archiver recorded no file type
            if kind and kind != stat.S_IFREG:
                skipped.append(f"{info.filename}: not a regular file")
                continue
            relative = _safe_name(info.filename)
            if relative is None:
                raise UnsafeArchiveError(f"{archive.name} contains an unsafe path: {info.filename!r}")
            if info.compress_size and info.file_size / info.compress_size > MAX_RATIO and info.file_size > CHUNK:
                raise UnsafeArchiveError(f"{info.filename} expands {info.file_size // info.compress_size}x; "
                                         f"the limit is {MAX_RATIO}x.")
            destination = target.joinpath(*relative.parts)
            destination.parent.mkdir(parents=True, exist_ok=True)
            written = 0
            with bundle.open(info) as source, destination.open("wb") as sink:
                while chunk := source.read(CHUNK):
                    written += len(chunk)
                    total += len(chunk)
                    # Sizes in the header can lie; count what is actually written.
                    if written > info.file_size or total > MAX_TOTAL_BYTES:
                        raise UnsafeArchiveError(f"{archive.name} expands past its declared size or the "
                                                 f"{MAX_TOTAL_BYTES // 1024**3} GB limit.")
                    sink.write(chunk)
    return skipped


@contextlib.contextmanager
def open_evidence(path: Path) -> Iterator[Path]:
    """Yield a folder holding the evidence at ``path``, a folder or a ZIP archive."""
    if path.is_dir():
        yield path
        return
    if not path.is_file():
        raise NotADirectoryError(f"{path} is not a folder or a ZIP archive.")
    if not zipfile.is_zipfile(path):
        raise NotADirectoryError(f"{path} is not a folder or a ZIP archive.")
    scratch = Path(tempfile.mkdtemp(prefix="case-zero-"))
    try:
        root = scratch / path.stem
        root.mkdir()
        extract(path, root)
        yield root
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
