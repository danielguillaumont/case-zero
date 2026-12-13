"""Browser history from the user's machine: Chromium ``History`` and Firefox ``places.sqlite``.

The files are SQLite databases. Case Zero copies each one to a private
temporary folder and opens the copy read-only and immutable, so the evidence
file is never touched and a browser that still holds it open can't interfere.
Every visit becomes one record for the web parser, with the URL, title, time,
how the page was reached and the page it came from.

Browser history doesn't say whose it is. Put each profile under a folder named
after the account (``Browser/jo@contoso.com/History``); the nearest folder name
that looks like an email address becomes the visit's user.
"""

from __future__ import annotations

import shutil
import sqlite3
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Iterator

MAGIC = b"SQLite format 3\x00"
NAMES = {"history", "places.sqlite"}
SUFFIXES = {".sqlite", ".db"}
MAX_VISITS = 1_000_000
MAX_BYTES = 2 * 1024**3
CHROME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)

# Chromium page transition core types (the low byte of visits.transition).
CHROME_TRANSITIONS = {0: "link", 1: "typed", 2: "auto_bookmark", 3: "auto_subframe", 4: "manual_subframe",
                      5: "generated", 6: "auto_toplevel", 7: "form_submit", 8: "reload", 9: "keyword",
                      10: "keyword_generated"}
CHROME_REDIRECT = 0x40000000 | 0x80000000  # client and server redirect qualifiers
FIREFOX_TRANSITIONS = {1: "link", 2: "typed", 3: "bookmark", 4: "embed", 5: "redirect_permanent",
                       6: "redirect_temporary", 7: "download", 8: "framed_link", 9: "reload"}


class HistoryError(ValueError):
    """The file looks like a browser history but can't be read as one."""


def is_history(path: Path) -> bool:
    if path.name.lower() not in NAMES and path.suffix.lower() not in SUFFIXES:
        return False
    try:
        with path.open("rb") as handle:
            return handle.read(16) == MAGIC
    except OSError:
        return False


def profile_user(display_name: str) -> str | None:
    for part in reversed(PurePosixPath(display_name).parts[:-1]):
        if "@" in part and "." in part.rsplit("@", 1)[1]:
            return part.lower()
    return None


def _chrome_time(value: Any) -> str | None:
    try:
        moment = CHROME_EPOCH + timedelta(microseconds=int(value))
    except (TypeError, ValueError, OverflowError):
        return None
    return moment.isoformat().replace("+00:00", "Z")


def _unix_time(value: Any) -> str | None:
    try:
        moment = UNIX_EPOCH + timedelta(microseconds=int(value))
    except (TypeError, ValueError, OverflowError):
        return None
    return moment.isoformat().replace("+00:00", "Z")


def _tables(db: sqlite3.Connection) -> set[str]:
    return {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}


def iter_history(path: Path, display_name: str) -> Iterator[tuple[str, dict[str, Any]]]:
    """Yield (locator, record) for each visit. Raises HistoryError when the file isn't a readable history."""
    if path.stat().st_size > MAX_BYTES:
        raise HistoryError(f"{display_name} is larger than {MAX_BYTES} bytes.")
    user = profile_user(display_name)
    with tempfile.TemporaryDirectory(prefix="casezero-history-") as scratch:
        copy = Path(scratch) / "history.sqlite"
        shutil.copyfile(path, copy)
        try:
            db = sqlite3.connect(f"{copy.as_uri()}?mode=ro&immutable=1", uri=True)
        except sqlite3.Error as exc:
            raise HistoryError(f"{display_name} could not be opened: {exc}") from None
        # A tampered or damaged file can hold bytes that are not UTF-8; keep reading and mark them.
        db.text_factory = lambda raw: raw.decode("utf-8", "replace")
        try:
            tables = _tables(db)
            if {"urls", "visits"} <= tables:
                rows = db.execute(
                    "SELECT v.id, u.url, u.title, v.visit_time, v.transition, f.url "
                    "FROM visits v JOIN urls u ON u.id = v.url "
                    "LEFT JOIN visits fv ON fv.id = v.from_visit LEFT JOIN urls f ON f.id = fv.url "
                    "ORDER BY v.id LIMIT ?", (MAX_VISITS,))
                for visit_id, url, title, when, transition, from_url in rows:
                    core = (transition or 0) & 0xFF
                    yield f"visit:{visit_id}", {
                        "BrowserHistory": "chromium", "visit_id": str(visit_id), "url": url, "title": title,
                        "visit_time": _chrome_time(when), "transition": CHROME_TRANSITIONS.get(core, str(core)),
                        "redirect": bool((transition or 0) & CHROME_REDIRECT), "from_url": from_url,
                        "profile_user": user,
                    }
            elif {"moz_places", "moz_historyvisits"} <= tables:
                rows = db.execute(
                    "SELECT v.id, p.url, p.title, v.visit_date, v.visit_type, fp.url "
                    "FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id "
                    "LEFT JOIN moz_historyvisits fv ON fv.id = v.from_visit LEFT JOIN moz_places fp ON fp.id = fv.place_id "
                    "ORDER BY v.id LIMIT ?", (MAX_VISITS,))
                for visit_id, url, title, when, kind, from_url in rows:
                    yield f"visit:{visit_id}", {
                        "BrowserHistory": "firefox", "visit_id": str(visit_id), "url": url, "title": title,
                        "visit_time": _unix_time(when), "transition": FIREFOX_TRANSITIONS.get(kind, str(kind)),
                        "redirect": kind in (5, 6), "from_url": from_url, "profile_user": user,
                    }
            else:
                raise HistoryError(f"{display_name} is a SQLite file but not a Chromium or Firefox history.")
        except (sqlite3.Error, UnicodeDecodeError, OverflowError) as exc:
            raise HistoryError(f"{display_name} could not be read: {exc}") from None
        finally:
            db.close()
