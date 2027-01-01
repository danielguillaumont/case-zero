"""Turn an evidence folder into one ordered, de-duplicated event list.

The folder is treated as untrusted: symlinks are skipped, only known
extensions are read, every file is hashed into a manifest, and records that
fail to parse are reported with their location rather than dropped silently.
"""

from __future__ import annotations

import hashlib
import os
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


# Below this much evidence one process is quicker than starting workers.
PARALLEL_MIN_BYTES = 48 * 1024 * 1024
# A file this big is split across workers by record number; smaller files go to one worker whole.
SHARD_MIN_BYTES = 8 * 1024 * 1024
MAX_WORKERS = 8


def _scan(path: Path, name: str, shard: int = 0, shards: int = 1) -> dict[str, Any]:
    """Read one file and parse the records whose number falls in this shard.

    Every shard decodes the whole file (decoding is the cheap part); each parses only its share. Shard 0 also
    reports the record count and the reader's issues, each tagged with the record number it came before, so the
    shards can be merged into exactly what one pass would give.
    """
    issues: list[ReadIssue] = []
    tagged: list[tuple[int, int, ReadIssue]] = []
    results: list[tuple[int, str, str, str | None, Any]] = []
    count = 0
    error = None
    try:
        records = iter_history(path, name) if is_history(path) else iter_records(path, name, issues)
        for locator, record in records:
            index = count
            count += 1
            if shard == 0 and issues:
                tagged.extend((index, 0, issue) for issue in issues)
                issues.clear()
            if index % shards != shard:
                continue
            parser = next((candidate for candidate in PARSERS if candidate.matches(record)), None)
            if parser is None:
                results.append((index, locator, "", None, None))
                continue
            record_hash = canonical_hash(record)
            results.append((index, locator, parser.SOURCE.value, record_hash,
                            parser.parse(record, Provenance(file=name, locator=locator, record_sha256=record_hash))))
    except (InputLimitError, HistoryError) as exc:
        error = str(exc)
    if shard == 0:
        tagged.extend((count, 0, issue) for issue in issues)
    return {"results": results, "records": count, "issues": tagged, "error": error, "shard": shard}


def _merge(parts: list[dict[str, Any]]) -> dict[str, Any]:
    if len(parts) == 1:
        return parts[0]
    results = sorted((row for part in parts for row in part["results"]), key=lambda row: row[0])
    return {"results": results, "records": parts[0]["records"], "issues": parts[0]["issues"], "error": parts[0]["error"]}


def _workers(files: list[Path], requested: int | None) -> int:
    if requested is not None:
        return max(1, min(requested, MAX_WORKERS))
    setting = os.environ.get("CASEZERO_WORKERS", "").strip()
    if setting.isdigit():
        return max(1, min(int(setting), MAX_WORKERS))
    try:
        import multiprocessing

        if multiprocessing.parent_process() is not None:
            return 1  # already a worker (a sweep triages tenants in parallel): don't nest pools
    except ImportError:
        return 1
    if sum(path.stat().st_size for path in files) < PARALLEL_MIN_BYTES:
        return 1
    return max(1, min(os.cpu_count() or 1, MAX_WORKERS))


def _scan_all(work: list[tuple[Path, str]], workers: int) -> list[dict[str, Any]]:
    """Scan every file, in parallel when there are workers and the platform allows it."""
    if workers > 1:
        try:
            return _scan_parallel(work, workers)
        except (ImportError, OSError, NotImplementedError, RuntimeError, AssertionError):
            pass  # no process support here (a browser, a locked-down host): read in this process
    return [_scan(path, name) for path, name in work]


def _scan_parallel(work: list[tuple[Path, str]], workers: int) -> list[dict[str, Any]]:
    import multiprocessing
    from concurrent.futures import ProcessPoolExecutor
    from concurrent.futures.process import BrokenProcessPool

    jobs: list[tuple[int, int, int]] = []  # (file number, shard, shards)
    for number, (path, _) in enumerate(work):
        shards = workers if path.stat().st_size >= SHARD_MIN_BYTES and not is_history(path) else 1
        jobs += [(number, shard, shards) for shard in range(shards)]
    method = "fork" if "fork" in multiprocessing.get_all_start_methods() and not _threaded() else "spawn"
    parts: dict[int, list[dict[str, Any]]] = {number: [] for number in range(len(work))}
    # This process takes shard 0 of each split file itself while the workers run the rest: results it makes
    # need no copying back, which is what parallel parsing would otherwise spend its gain on.
    mine = [job for job in jobs if job[2] > 1 and job[1] == 0]
    theirs = [job for job in jobs if job not in mine]
    try:
        with ProcessPoolExecutor(max_workers=max(1, workers - 1),
                                 mp_context=multiprocessing.get_context(method)) as pool:
            futures = [(number, pool.submit(_scan, work[number][0], work[number][1], shard, shards))
                       for number, shard, shards in theirs]
            for number, shard, shards in mine:
                parts[number].append(_scan(work[number][0], work[number][1], shard, shards))
            for number, future in futures:
                parts[number].append(future.result())
    except BrokenProcessPool as exc:
        raise RuntimeError(str(exc)) from exc
    for number in parts:
        parts[number].sort(key=lambda part: part["shard"])
    merged = [_merge(parts[number]) for number in range(len(work))]
    # Strings copied back from the workers are fresh objects: share them again, as a single pass would, so the
    # analysis compares by identity and a month of logs keeps one copy of each user, address and agent.
    for result in merged:
        for row in result["results"]:
            outcome = row[4]
            if outcome is not None and not isinstance(outcome, str):
                for event in outcome if isinstance(outcome, list) else (outcome,):
                    event.__post_init__()
    return merged


def _threaded() -> bool:
    import threading

    return threading.active_count() > 1


def ingest(root: Path, workers: int | None = None) -> IngestResult:
    """Read every evidence file under ``root``.

    ``workers`` processes share the parsing of large evidence (default: one per core, up to 8, once the evidence
    passes 48 MB; ``CASEZERO_WORKERS`` overrides). The result is identical to a single pass.
    """
    root = root.resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"{root} is not a folder.")

    events: list[Event] = []
    reports: list[FileReport] = []
    issues: list[ReadIssue] = []
    seen: set[tuple[str, str]] = set()

    work: list[tuple[Path, str]] = []
    for path in _candidate_files(root):
        name = path.relative_to(root).as_posix()
        report = FileReport(path=name, sha256=_sha256_file(path), bytes=path.stat().st_size)
        reports.append(report)
        if name in CONFIG_PATHS:
            # Tenant settings are read whole by the posture check, not parsed as log records.
            report.role = "configuration"
            continue
        work.append((path, name))
    scanned = dict(zip((name for _, name in work), _scan_all(work, _workers([p for p, _ in work], workers))))

    for report in reports:
        if report.role != "logs":
            continue
        result = scanned[report.path]
        name = report.path
        report.records = result["records"]
        sources: Counter[str] = Counter()
        rejected: list[tuple[int, int, ReadIssue]] = []
        for index, locator, source, record_hash, outcome in result["results"]:
            if record_hash is None:
                report.unrecognized += 1
                continue
            key = (source, record_hash)
            if key in seen:
                report.duplicates += 1
                continue
            if isinstance(outcome, str):
                report.rejected += 1
                rejected.append((index, 1, ReadIssue(name, locator, outcome)))
                continue
            seen.add(key)
            for event in outcome if isinstance(outcome, list) else (outcome,):
                events.append(event)
                sources[event.source.value] += 1
            report.parsed += 1
        issues.extend(issue for _, _, issue in sorted(result["issues"] + rejected, key=lambda row: (row[0], row[1])))
        if result["error"] is not None:
            report.skipped_reason = result["error"]
            issues.append(ReadIssue(name, "file", result["error"]))
        report.sources = dict(sorted(sources.items()))

    events = _name_graph_users(_stamp_snapshots(events))
    events.sort(key=lambda event: (event.timestamp, event.source.value, event.provenance.record_sha256))
    return IngestResult(root=str(root), events=events, files=reports, issues=issues, configuration=load_config(root))


def _name_graph_users(events: list[Event]) -> list[Event]:
    """Graph activity logs name users by object ID. Sign-ins carry both, so put the sign-in name on those calls."""
    if not any(event.source is Source.GRAPH_ACTIVITY for event in events):
        return events
    names = {str(event.details["user_object_id"]).lower(): event.user for event in events
             if event.source is Source.ENTRA_SIGNIN and event.user and event.details.get("user_object_id")}
    return [replace(event, user=names[event.user]) if event.source is Source.GRAPH_ACTIVITY and event.user in names
            else event for event in events]


def _stamp_snapshots(events: list[Event]) -> list[Event]:
    """Give undated configuration records the time the logs end: that is when they were seen in place."""
    if not any(event.timestamp == SNAPSHOT for event in events):
        return events
    dated = [event.timestamp for event in events if event.timestamp != SNAPSHOT]
    seen = max(dated) if dated else datetime(1970, 1, 1, tzinfo=timezone.utc)
    return [replace(event, timestamp=seen) if event.timestamp == SNAPSHOT else event for event in events]
