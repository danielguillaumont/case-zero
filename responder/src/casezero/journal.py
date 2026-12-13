"""The case journal: what the responders did and decided, in order, and provably so.

``case-zero journal add <report folder> --by NAME "what happened"`` appends one
entry to ``journal.jsonl`` beside the report. Each entry carries:

* ``seq``: 1, 2, 3 ... with no gaps;
* ``at``: the UTC time it was written;
* ``by`` and ``kind`` (note, action, decision, handoff, evidence);
* ``text``: what happened, one line, control characters removed;
* ``case_sha256``: the fingerprint of the case it was written against;
* ``prev``: the SHA-256 of the previous line exactly as stored (64 zeros for
  the first), so changing, removing or reordering any earlier entry breaks
  every hash after it.

``case-zero journal verify`` re-walks the chain and names the first entry
that doesn't fit. The chain proves the journal was not edited *after the
fact*; it does not prove who wrote an entry. For that, bundle the folder and
sign it (``case-zero bundle --sign-key``): the custody record pins the
journal's last hash, so an attacker would have to forge the signature too.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from casezero.safe_text import one_line

JOURNAL = "journal.jsonl"
GENESIS = "0" * 64
KINDS = ("note", "action", "decision", "handoff", "evidence")
MAX_TEXT = 2000
MAX_ENTRIES = 100_000


class JournalError(ValueError):
    pass


def _line_hash(line: str) -> str:
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


def _case_sha(folder: Path) -> str:
    path = folder / "case.json"
    if not path.is_file():
        raise JournalError(f"No case.json in {folder}. Point journal at the folder triage wrote.")
    return json.loads(path.read_text(encoding="utf-8"))["case_sha256"]


def _lines(folder: Path) -> list[str]:
    path = folder / JOURNAL
    if not path.is_file():
        return []
    raw = path.read_bytes()
    if raw and not raw.endswith(b"\n"):
        raise JournalError(f"{JOURNAL} doesn't end with a newline: it was cut off or edited by hand.")
    lines = raw.decode("utf-8").split("\n")[:-1] if raw else []
    if len(lines) > MAX_ENTRIES:
        raise JournalError(f"{JOURNAL} has more than {MAX_ENTRIES} entries.")
    return lines


def verify(folder: Path) -> dict[str, Any]:
    """Walk the chain. ``ok`` is False at the first entry that doesn't fit, which ``broken`` names."""
    folder = Path(folder)
    case_sha = _case_sha(folder)
    entries: list[dict[str, Any]] = []
    prev = GENESIS
    problem = None
    try:
        lines = _lines(folder)
    except (JournalError, UnicodeDecodeError) as exc:
        return {"ok": False, "entries": [], "head": None, "broken": {"seq": None, "reason": str(exc)}}
    for number, line in enumerate(lines, 1):
        try:
            entry = json.loads(line)
        except ValueError:
            problem = {"seq": number, "reason": "not valid JSON"}
            break
        if not isinstance(entry, dict):
            problem = {"seq": number, "reason": "not a journal entry"}
            break
        if entry.get("seq") != number:
            problem = {"seq": number, "reason": f"sequence number is {entry.get('seq')!r}, expected {number} "
                                                "(an entry was removed, added or moved)"}
            break
        if entry.get("prev") != prev:
            problem = {"seq": number, "reason": "doesn't chain to the entry before it (an earlier entry was changed)"}
            break
        if entry.get("kind") not in KINDS or not isinstance(entry.get("text"), str) or not entry.get("by"):
            problem = {"seq": number, "reason": "missing who, what or kind"}
            break
        if json.dumps(entry, sort_keys=True, ensure_ascii=False, separators=(",", ":")) != line:
            problem = {"seq": number, "reason": "not in the journal's canonical form (edited by hand)"}
            break
        entries.append(entry)
        prev = _line_hash(line)
    stale = [e["seq"] for e in entries if e.get("case_sha256") != case_sha]
    return {"ok": problem is None, "entries": entries, "head": prev if problem is None else None,
            "broken": problem, "other_case": stale}


def add(folder: Path, text: str, by: str, kind: str = "note", now: datetime | None = None) -> dict[str, Any]:
    folder = Path(folder)
    if kind not in KINDS:
        raise JournalError(f"kind must be one of {', '.join(KINDS)}")
    clean = one_line(" ".join((text or "").split()), MAX_TEXT)
    who = one_line(" ".join((by or "").split()), 200)
    if not clean or not who:
        raise JournalError("an entry needs text and the name of who wrote it (--by)")
    state = verify(folder)
    if not state["ok"]:
        raise JournalError(f"The journal is broken at entry {state['broken']['seq']}: {state['broken']['reason']}. "
                           "Nothing was added; keep the broken file as evidence and start a new folder's journal.")
    entry = {
        "seq": len(state["entries"]) + 1,
        "at": (now or datetime.now(timezone.utc)).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "by": who,
        "kind": kind,
        "text": clean,
        "case_sha256": _case_sha(folder),
        "prev": state["head"],
    }
    line = json.dumps(entry, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    with (folder / JOURNAL).open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(line + "\n")
    return {**entry, "hash": _line_hash(line)}


def merge(folder: Path, other: Path, now: datetime | None = None) -> dict[str, Any]:
    """Append another copy's entries that this journal lacks, after the history the two share.

    Two analysts working from copies of one report folder each add entries. Both journals must be intact and
    start the same way (identical lines up to where they fork). The other copy's later entries are appended
    here, re-chained, each recording who wrote it, when, and its original sequence number and hash, so
    nothing either analyst wrote is lost or reworded and the result verifies as one chain.
    """
    folder, other = Path(folder), Path(other)
    mine, theirs = verify(folder), verify(other)
    for name, state in (("this journal", mine), ("the other journal", theirs)):
        if not state["ok"]:
            raise JournalError(f"{name} is broken at entry {state['broken']['seq']}: {state['broken']['reason']}")
    shared = 0
    for a, b in zip(mine["entries"], theirs["entries"]):
        if a != b:
            break
        shared += 1
    already = {(e.get("merged_from") or {}).get("hash") for e in mine["entries"]}
    lines = _lines(other)
    added = []
    for entry, line in zip(theirs["entries"][shared:], lines[shared:]):
        original = _line_hash(line)
        if original in already:
            continue
        if entry.get("merged_from"):
            raise JournalError(f"entry {entry['seq']} of the other journal was itself merged; merge its source instead")
        state = verify(folder)
        record = {key: entry[key] for key in ("at", "by", "kind", "text", "case_sha256")}
        record.update({"seq": len(state["entries"]) + 1, "prev": state["head"],
                       "merged_from": {"seq": entry["seq"], "hash": original,
                                       "at": (now or datetime.now(timezone.utc)).isoformat(timespec="seconds")
                                       .replace("+00:00", "Z")}})
        text = json.dumps(record, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        with (folder / JOURNAL).open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(text + "\n")
        added.append(record)
    return {"shared": shared, "added": len(added), "entries": len(verify(folder)["entries"])}


def head(folder: Path) -> dict[str, Any] | None:
    """For the custody record: how many entries, and the hash of the last line."""
    if not (Path(folder) / JOURNAL).is_file():
        return None
    state = verify(folder)
    return {"entries": len(state["entries"]), "head": state["head"], "ok": state["ok"]}
