"""Bounded readers for the container formats Microsoft log exports come in.

Exports arrive as a JSON array, newline-delimited JSON or CSV, usually UTF-8
with a BOM when PowerShell wrote them. Readers yield ``(locator, record)``
pairs and report unreadable records instead of stopping, because one corrupt
line must not hide the rest of an incident.
"""

from __future__ import annotations

import csv
import json
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MAX_FILE_BYTES = 2 * 1024**3  # streaming formats
MAX_JSON_ARRAY_BYTES = 512 * 1024**2  # arrays are loaded whole
MAX_RECORDS_PER_FILE = 5_000_000
MAX_LINE_BYTES = 4 * 1024**2

csv.field_size_limit(MAX_LINE_BYTES)


class InputLimitError(ValueError):
    """The file exceeds a resource bound and was not read."""


@dataclass(frozen=True, slots=True)
class ReadIssue:
    file: str
    locator: str
    reason: str


def detect_container(path: Path) -> str:
    """Return 'json_array', 'ndjson' or 'csv' from the first meaningful byte."""
    with path.open("r", encoding="utf-8-sig", errors="replace") as handle:
        while True:
            char = handle.read(1)
            if not char:
                return "ndjson"  # empty file; yields nothing either way
            if not char.isspace():
                break
    if char == "[":
        return "json_array"
    if char == "{":
        return "ndjson"
    return "csv"


def iter_records(path: Path, display_name: str, issues: list[ReadIssue]) -> Iterator[tuple[str, dict[str, Any]]]:
    size = path.stat().st_size
    if size > MAX_FILE_BYTES:
        raise InputLimitError(f"{display_name} is {size} bytes; the limit is {MAX_FILE_BYTES}.")
    container = detect_container(path)
    if container == "json_array":
        yield from _iter_json_array(path, display_name, size, issues)
    elif container == "ndjson":
        yield from _iter_ndjson(path, display_name, issues)
    else:
        yield from _iter_csv(path, display_name, issues)


def _iter_json_array(path: Path, name: str, size: int, issues: list[ReadIssue]):
    if size > MAX_JSON_ARRAY_BYTES:
        raise InputLimitError(
            f"{name} is a {size} byte JSON array; arrays over {MAX_JSON_ARRAY_BYTES} bytes "
            "must be re-exported as NDJSON or CSV."
        )
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        issues.append(ReadIssue(name, "file", f"invalid JSON: {exc}"))
        return
    if not isinstance(data, list):
        issues.append(ReadIssue(name, "file", "expected a JSON array of records"))
        return
    if len(data) > MAX_RECORDS_PER_FILE:
        raise InputLimitError(f"{name} has {len(data)} records; the limit is {MAX_RECORDS_PER_FILE}.")
    for index, item in enumerate(data):
        if isinstance(item, dict):
            yield f"index:{index}", item
        else:
            issues.append(ReadIssue(name, f"index:{index}", "record is not a JSON object"))


def _iter_ndjson(path: Path, name: str, issues: list[ReadIssue]):
    count = 0
    with path.open("r", encoding="utf-8-sig", errors="replace") as handle:
        for number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            locator = f"line:{number}"
            if len(line) > MAX_LINE_BYTES:
                issues.append(ReadIssue(name, locator, "line exceeds size limit"))
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError as exc:
                issues.append(ReadIssue(name, locator, f"invalid JSON: {exc.msg}"))
                continue
            if not isinstance(item, dict):
                issues.append(ReadIssue(name, locator, "record is not a JSON object"))
                continue
            count += 1
            if count > MAX_RECORDS_PER_FILE:
                raise InputLimitError(f"{name} has more than {MAX_RECORDS_PER_FILE} records.")
            yield locator, item


def _iter_csv(path: Path, name: str, issues: list[ReadIssue]):
    with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames:
            issues.append(ReadIssue(name, "file", "CSV has no header row"))
            return
        count = 0
        try:
            for row in reader:
                # line_num is the physical line the row ended on; quoted
                # newlines make that the most useful locator to report.
                locator = f"line:{reader.line_num}"
                if None in row:
                    issues.append(ReadIssue(name, locator, "row has more fields than the header"))
                    continue
                count += 1
                if count > MAX_RECORDS_PER_FILE:
                    raise InputLimitError(f"{name} has more than {MAX_RECORDS_PER_FILE} records.")
                yield locator, {key.strip(): value for key, value in row.items() if key is not None}
        except csv.Error as exc:
            issues.append(ReadIssue(name, f"line:{reader.line_num}", f"CSV error: {exc}"))
