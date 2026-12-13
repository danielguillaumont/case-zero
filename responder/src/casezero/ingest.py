"""Turn an evidence folder into one ordered, de-duplicated event list.

The folder is treated as untrusted: symlinks are skipped, only known
extensions are read, every file is hashed into a manifest, and records that
fail to parse are reported with their location rather than dropped silently.
"""

from __future__ import annotations

import hashlib
from collections import Counter
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from casezero.model import PLATFORMS, Event, Provenance, Source, canonical_hash, platforms_of
from casezero.parsers import PARSERS
from casezero.parsers.mailbox_state import SNAPSHOT
from casezero.posture import CONFIG_FILES, CONFIG_FOLDER, load_config
from casezero.browser import HistoryError, is_history, iter_history
from casezero.reader import InputLimitError, ReadIssue, iter_records

EXTENSIONS = {".json", ".jsonl", ".ndjson", ".csv"}
MAX_FILES = 10_000
CONFIG_PATHS = {f"{CONFIG_FOLDER}/{name}" for name in CONFIG_FILES.values()}




@dataclass(slots=True)
class FileReport:
    path: str
    sha256: str
    bytes: int
    records: int = 0
    parsed: int = 0
    duplicates: int = 0
    unrecognized: int = 0
    rejected: int = 0
    sources: dict[str, int] = field(default_factory=dict)
    skipped_reason: str | None = None
    role: str = "logs"


@dataclass(slots=True)
class IngestResult:
    root: str
    events: list[Event]
    files: list[FileReport]
    issues: list[ReadIssue]
    configuration: dict[str, Any] | None = None

    def summary(self) -> dict[str, Any]:
        by_source = Counter(event.source.value for event in self.events)
        # A message trace names every sender that mailed the tenant, so it doesn't count toward accounts.
        users = sorted({event.user for event in self.events if event.user and event.source is not Source.MESSAGE_TRACE})
        first: datetime | None = self.events[0].timestamp if self.events else None
        last: datetime | None = self.events[-1].timestamp if self.events else None
        return {
            "events": len(self.events),
            "by_source": dict(sorted(by_source.items())),
            "platforms": platforms_of({Source(name) for name in by_source}),
            "missing_sources": sorted(
                source.value
                for platform in platforms_of({Source(name) for name in by_source})
                for source in PLATFORMS[platform]
                if source.value not in by_source
            ),
            "users": len(users),
            "first_event": first.isoformat().replace("+00:00", "Z") if first else None,
            "last_event": last.isoformat().replace("+00:00", "Z") if last else None,
            "files_read": sum(1 for report in self.files if report.skipped_reason is None),
            "files_skipped": sum(1 for report in self.files if report.skipped_reason is not None),
            "duplicates_removed": sum(report.duplicates for report in self.files),
            "unrecognized_records": sum(report.unrecognized for report in self.files),
            "rejected_records": sum(report.rejected for report in self.files),
            "issues": len(self.issues),
        }


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _candidate_files(root: Path) -> list[Path]:
    files = []
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        if path.suffix.lower() in EXTENSIONS or is_history(path):
            files.append(path)
        if len(files) > MAX_FILES:
            raise InputLimitError(f"Evidence folder has more than {MAX_FILES} log files.")
    return files


def ingest(root: Path) -> IngestResult:
    root = root.resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"{root} is not a folder.")

    events: list[Event] = []
    reports: list[FileReport] = []
    issues: list[ReadIssue] = []
    seen: set[tuple[str, str]] = set()

    for path in _candidate_files(root):
        name = path.relative_to(root).as_posix()
        report = FileReport(path=name, sha256=_sha256_file(path), bytes=path.stat().st_size)
        reports.append(report)
        if name in CONFIG_PATHS:
            # Tenant settings are read whole by the posture check, not parsed as log records.
            report.role = "configuration"
            continue
        sources: Counter[str] = Counter()
        try:
            records = iter_history(path, name) if is_history(path) else iter_records(path, name, issues)
            for locator, record in records:
                report.records += 1
                parser = next((candidate for candidate in PARSERS if candidate.matches(record)), None)
                if parser is None:
                    report.unrecognized += 1
                    continue
                record_hash = canonical_hash(record)
                key = (parser.SOURCE.value, record_hash)
                if key in seen:
                    report.duplicates += 1
                    continue
                outcome = parser.parse(record, Provenance(file=name, locator=locator, record_sha256=record_hash))
                if isinstance(outcome, str):
                    report.rejected += 1
                    issues.append(ReadIssue(name, locator, outcome))
                    continue
                seen.add(key)
                for event in outcome if isinstance(outcome, list) else (outcome,):
                    events.append(event)
                    sources[event.source.value] += 1
                report.parsed += 1
        except (InputLimitError, HistoryError) as exc:
            report.skipped_reason = str(exc)
            issues.append(ReadIssue(name, "file", str(exc)))
        report.sources = dict(sorted(sources.items()))

    events = _stamp_snapshots(events)
    events.sort(key=lambda event: (event.timestamp, event.source.value, event.provenance.record_sha256))
    return IngestResult(root=str(root), events=events, files=reports, issues=issues, configuration=load_config(root))


def _stamp_snapshots(events: list[Event]) -> list[Event]:
    """Give undated configuration records the time the logs end: that is when they were seen in place."""
    if not any(event.timestamp == SNAPSHOT for event in events):
        return events
    dated = [event.timestamp for event in events if event.timestamp != SNAPSHOT]
    seen = max(dated) if dated else datetime(1970, 1, 1, tzinfo=timezone.utc)
    return [replace(event, timestamp=seen) if event.timestamp == SNAPSHOT else event for event in events]
