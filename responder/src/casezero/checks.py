"""Custom checks as data: a team's own patterns in TOML, tested like the built-in pack.

A check matches events by log, operation and field conditions, optionally counts
them in a time window, and raises a finding that cites every record it rests on.
The rule language is a fixed set of operators parsed with ``tomllib``: loading a
check never runs code from the file.

    [[check]]
    id = "custom.payroll_rule"
    title = "Inbox rule that mentions payroll"
    severity = "high"
    phase = "defense_evasion"
    logs = ["ual"]
    operations = ["New-InboxRule", "Set-InboxRule"]
    summary = "Rule created by {user} from {ip} mentions payroll."
    where = [{ field = "details.parameters", op = "matches", value = "(?i)payroll|direct deposit" }]

    [[check.expect]]
    fires = true
    records = [{ log = "ual", operation = "New-InboxRule", user = "a@x.com", ip = "203.0.113.9",
                 details = { parameters = "SubjectContainsWords=payroll" } }]
"""

from __future__ import annotations

import hashlib
import re
import tomllib
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from casezero.detections import PHASES, SEVERITY_ORDER, Context, Detection, Finding
from casezero.model import Event, Provenance, Source, canonical_hash, parse_timestamp

MAX_FILES = 200
MAX_CHECKS = 500
MAX_PATTERN = 500
MAX_FIELD = 4096  # longest field value a condition looks at
MAX_EVIDENCE = 50
ID = re.compile(r"^custom\.[a-z0-9][a-z0-9_.-]{1,63}$")
TOP = {"id", "title", "severity", "phase", "description", "summary", "logs", "operations", "where", "threshold", "expect"}
FIELDS = {"user", "ip", "user_agent", "application", "success", "country", "operation", "source"}
OPS = {"equals", "not_equals", "in", "not_in", "contains", "not_contains", "starts_with", "ends_with", "matches",
       "not_matches", "exists", "missing", "external", "internal"}
PER = {"user": lambda e: (e.user,), "ip": lambda e: (e.ip,), "user_ip": lambda e: (e.user, e.ip), "tenant": lambda e: ()}
UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
NESTED = re.compile(r"\((?:[^()\\]|\\.)*[+*}]\)\s*[+*{]")  # (x+)+ (x*)* (x{2,}){3}: catastrophic backtracking
PLACEHOLDER = re.compile(r"\{([a-z_]+(?:\.[A-Za-z0-9_]+)*)\}")


class CheckError(ValueError):
    """A check file that can't be used, with the file and check named."""


@dataclass(frozen=True)
class Condition:
    field: str
    op: str
    value: Any = None
    pattern: re.Pattern[str] | None = None


@dataclass
class Check:
    id: str
    title: str
    severity: str
    phase: str
    description: str
    summary: str
    logs: tuple[Source, ...]
    operations: frozenset[str]
    where: tuple[Condition, ...]
    count: int = 1
    within: timedelta | None = None
    per: str = "user"
    expect: list[dict[str, Any]] = field(default_factory=list)
    file: str = ""

    def detection(self) -> Detection:
        return Detection(self.id, self.title, self.phase, self.logs, lambda ctx: run(self, ctx), self.description)


@dataclass
class CheckSet:
    checks: list[Check]
    files: list[dict[str, str]]

    @property
    def sha256(self) -> str:
        return hashlib.sha256("".join(f["path"] + f["sha256"] for f in self.files).encode()).hexdigest()

    def detections(self) -> list[Detection]:
        return [c.detection() for c in self.checks]

    def summary(self) -> dict[str, Any]:
        return {"files": self.files, "checks": [c.id for c in self.checks], "sha256": self.sha256}


# ------------------------------------------------------------------- loading

def _duration(text: Any, where: str) -> timedelta:
    match = re.fullmatch(r"\s*(\d{1,6})\s*([smhd])\s*", str(text))
    if not match:
        raise CheckError(f"{where}: within must look like 30s, 10m, 6h or 2d, not {text!r}.")
    return timedelta(seconds=int(match.group(1)) * UNITS[match.group(2)])


def _field_ok(name: str) -> bool:
    return name in FIELDS or bool(re.fullmatch(r"details(\.[A-Za-z0-9_]+){1,4}", name))


def _condition(raw: Any, where: str) -> Condition:
    if not isinstance(raw, dict) or set(raw) - {"field", "op", "value"}:
        raise CheckError(f"{where}: each condition is {{ field, op, value }}.")
    name, op, value = raw.get("field"), raw.get("op"), raw.get("value")
    if not isinstance(name, str) or not _field_ok(name):
        raise CheckError(f"{where}: unknown field {name!r}. Use {', '.join(sorted(FIELDS))} or details.<key>.")
    if op not in OPS:
        raise CheckError(f"{where}: unknown op {op!r}. Use one of {', '.join(sorted(OPS))}.")
    pattern = None
    if op in ("exists", "missing", "external", "internal"):
        if value is not None:
            raise CheckError(f"{where}: {op} takes no value.")
    elif op in ("in", "not_in"):
        if not isinstance(value, list) or not value or not all(isinstance(v, (str, int, bool)) for v in value):
            raise CheckError(f"{where}: {op} needs a non-empty list of values.")
        value = [str(v).lower() for v in value]
    elif op in ("matches", "not_matches"):
        if not isinstance(value, str) or not value or len(value) > MAX_PATTERN:
            raise CheckError(f"{where}: {op} needs a regular expression of at most {MAX_PATTERN} characters.")
        if NESTED.search(value):
            raise CheckError(f"{where}: nested repetition like (a+)+ can stall on hostile log text; rewrite the pattern.")
        try:
            pattern = re.compile(value)
        except re.error as exc:
            raise CheckError(f"{where}: bad regular expression: {exc}.") from None
    elif not isinstance(value, (str, int, float, bool)):
        raise CheckError(f"{where}: {op} needs a value.")
    else:
        value = str(value).lower()
    return Condition(name, op, value, pattern)


def _check(raw: Any, file: str, index: int) -> Check:
    where = f"{file} check {index + 1}"
    if not isinstance(raw, dict):
        raise CheckError(f"{where}: not a table.")
    unknown = set(raw) - TOP
    if unknown:
        raise CheckError(f"{where}: unknown key(s) {', '.join(sorted(unknown))}.")
    cid = raw.get("id")
    if not isinstance(cid, str) or not ID.match(cid):
        raise CheckError(f"{where}: id must start with 'custom.' and use lower-case letters, digits, '.', '_' or '-'.")
    where = f"{file} {cid}"
    for key in ("title", "summary"):
        if not isinstance(raw.get(key), str) or not raw[key].strip():
            raise CheckError(f"{where}: {key} is required.")
    severity = raw.get("severity", "medium")
    if severity not in SEVERITY_ORDER:
        raise CheckError(f"{where}: severity must be high, medium, low or info.")
    phase = raw.get("phase", "initial_access")
    if phase not in PHASES:
        raise CheckError(f"{where}: unknown phase {phase!r}.")
    logs_raw = raw.get("logs")
    if not isinstance(logs_raw, list) or not logs_raw:
        raise CheckError(f"{where}: logs is required, for example logs = [\"ual\"].")
    try:
        logs = tuple(Source(str(log)) for log in logs_raw)
    except ValueError:
        raise CheckError(f"{where}: unknown log in {logs_raw}. Use {', '.join(s.value for s in Source)}.") from None
    operations = raw.get("operations", [])
    if not isinstance(operations, list) or not all(isinstance(o, str) for o in operations):
        raise CheckError(f"{where}: operations is a list of operation names.")
    where_raw = raw.get("where", [])
    if not isinstance(where_raw, list):
        raise CheckError(f"{where}: where is a list of conditions.")
    conditions = tuple(_condition(c, f"{where} condition {i + 1}") for i, c in enumerate(where_raw))
    if not operations and not conditions:
        raise CheckError(f"{where}: give operations or at least one where condition, or it would match every record.")
    for name in PLACEHOLDER.findall(raw["summary"]):
        if not (_field_ok(name) or name in ("count", "first", "last")):
            raise CheckError(f"{where}: summary placeholder {{{name}}} is not a field.")
    check = Check(cid, raw["title"].strip(), severity, phase, str(raw.get("description") or raw["title"]).strip(),
                  raw["summary"].strip(), logs, frozenset(o.lower() for o in operations), conditions, file=file)
    threshold = raw.get("threshold")
    if threshold is not None:
        if not isinstance(threshold, dict) or set(threshold) - {"count", "within", "per"}:
            raise CheckError(f"{where}: threshold is {{ count, within, per }}.")
        count = threshold.get("count")
        if not isinstance(count, int) or not 1 <= count <= 100000:
            raise CheckError(f"{where}: threshold count must be a whole number from 1 to 100000.")
        per = threshold.get("per", "user")
        if per not in PER:
            raise CheckError(f"{where}: threshold per must be user, ip, user_ip or tenant.")
        check.count, check.per = count, per
        check.within = _duration(threshold["within"], where) if "within" in threshold else None
    expect = raw.get("expect", [])
    if not isinstance(expect, list) or not all(isinstance(x, dict) for x in expect):
        raise CheckError(f"{where}: expect is a list of {{ fires, records }} tables.")
    check.expect = expect
    return check


def load(paths: list[Path]) -> CheckSet:
    """Load every ``*.toml`` in the given files or folders. Raises CheckError on the first problem."""
    files: list[Path] = []
    for path in paths:
        if path.is_dir():
            files.extend(sorted(p for p in path.rglob("*.toml") if p.is_file() and not p.is_symlink()))
        elif path.is_file():
            files.append(path)
        else:
            raise CheckError(f"{path}: not found.")
    if len(files) > MAX_FILES:
        raise CheckError(f"More than {MAX_FILES} check files.")
    checks: list[Check] = []
    seen: dict[str, str] = {}
    hashes = []
    for path in files:
        data = path.read_bytes()
        hashes.append({"path": path.name, "sha256": hashlib.sha256(data).hexdigest()})
        try:
            doc = tomllib.loads(data.decode("utf-8-sig"))
        except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
            raise CheckError(f"{path.name}: not valid TOML: {exc}.") from None
        if set(doc) - {"check"}:
            raise CheckError(f"{path.name}: only [[check]] tables are allowed at the top level.")
        for index, raw in enumerate(doc.get("check", [])):
            check = _check(raw, path.name, index)
            if check.id in seen:
                raise CheckError(f"{path.name}: {check.id} is already defined in {seen[check.id]}.")
            seen[check.id] = path.name
            checks.append(check)
    if len(checks) > MAX_CHECKS:
        raise CheckError(f"More than {MAX_CHECKS} checks.")
    return CheckSet(checks, hashes)


# ------------------------------------------------------------------- running

def _value(event: Event, name: str) -> Any:
    if name == "source":
        return event.source.value
    if not name.startswith("details."):
        return getattr(event, name)
    current: Any = event.details
    for key in name.split(".")[1:]:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current


def _text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple)):
        return " ".join(_text(v) for v in value)[:MAX_FIELD]
    if isinstance(value, dict):
        return " ".join(f"{k}={_text(v)}" for k, v in value.items())[:MAX_FIELD]
    return str(value)[:MAX_FIELD]


def _holds(cond: Condition, event: Event, ctx: Context) -> bool:
    raw = _value(event, cond.field)
    present = raw is not None and raw != "" and raw != [] and raw != {}
    if cond.op == "exists":
        return present
    if cond.op == "missing":
        return not present
    if cond.op in ("external", "internal"):
        if not present:
            return False
        addresses = raw if isinstance(raw, list) else re.split(r"[;,\s]+", str(raw))
        external = any(ctx.is_external(str(a)) for a in addresses if "@" in str(a))
        return external if cond.op == "external" else not external
    text = _text(raw) if present else ""
    if cond.op in ("matches", "not_matches"):
        found = bool(present and cond.pattern.search(text))
        return found if cond.op == "matches" else not found
    low = text.lower()
    if cond.op == "equals":
        return present and low == cond.value
    if cond.op == "not_equals":
        return low != cond.value
    if cond.op == "in":
        return present and low in cond.value
    if cond.op == "not_in":
        return low not in cond.value
    if cond.op == "contains":
        return present and cond.value in low
    if cond.op == "not_contains":
        return cond.value not in low
    if cond.op == "starts_with":
        return present and low.startswith(cond.value)
    return present and low.endswith(cond.value)  # ends_with


def matches(check: Check, event: Event, ctx: Context) -> bool:
    if event.source not in check.logs:
        return False
    if check.operations and event.operation.lower() not in check.operations:
        return False
    return all(_holds(c, event, ctx) for c in check.where)


def _windows(events: list[Event], count: int, within: timedelta | None) -> list[list[Event]]:
    if within is None:
        return [events] if len(events) >= count else []
    runs, start = [], 0
    while start + count <= len(events):
        if events[start + count - 1].timestamp - events[start].timestamp <= within:
            end = start + count - 1
            while end + 1 < len(events) and events[end + 1].timestamp - events[end].timestamp <= within:
                end += 1
            runs.append(events[start : end + 1])
            start = end + 1
        else:
            start += 1
    return runs


def _summary(check: Check, group: list[Event]) -> str:
    first = group[0]

    def fill(match: re.Match[str]) -> str:
        name = match.group(1)
        if name == "count":
            return str(len(group))
        if name == "first":
            return first.timestamp.isoformat().replace("+00:00", "Z")
        if name == "last":
            return group[-1].timestamp.isoformat().replace("+00:00", "Z")
        value = _value(first, name)
        return _text(value)[:200] if value not in (None, "") else "unknown"

    return PLACEHOLDER.sub(fill, check.summary)


def run(check: Check, ctx: Context) -> list[Finding]:
    hits = sorted((e for e in ctx.events if matches(check, e, ctx)), key=lambda e: e.timestamp)
    if not hits:
        return []
    findings = []
    if check.count == 1 and check.within is None:
        groups = [[e] for e in hits]
    else:
        keyed: dict[tuple, list[Event]] = defaultdict(list)
        for event in hits:
            keyed[PER[check.per](event)].append(event)
        groups = [run_ for _, events in sorted(keyed.items(), key=lambda kv: str(kv[0]))
                  for run_ in _windows(events, check.count, check.within)]
    for group in groups:
        users = {e.user for e in group if e.user}
        ips = sorted({e.ip for e in group if e.ip})
        findings.append(Finding(
            check.id, check.title, check.severity, check.phase, users.pop() if len(users) == 1 else None,
            group[0].timestamp, _summary(check, group), [e.event_id for e in group][:MAX_EVIDENCE], ips[:20],
            {"custom": True, "check_file": check.file, "matched": len(group)},
        ))
    return findings


# ------------------------------------------------------------------- testing

def _event(record: dict[str, Any], index: int) -> Event:
    when = parse_timestamp(str(record.get("time") or "")) or datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(minutes=index)
    source = Source(str(record.get("log", "ual")))
    details = record.get("details") or {}
    return Event(
        timestamp=when, source=source, operation=str(record.get("operation") or ""),
        user=(str(record["user"]).lower() if record.get("user") else None), ip=record.get("ip"),
        user_agent=record.get("user_agent"), application=record.get("application"), success=record.get("success"),
        country=record.get("country"),
        provenance=Provenance("expect", f"index:{index}", canonical_hash([index, record])), details=dict(details),
    )


def run_examples(checks: CheckSet, tenant_domains: tuple[str, ...] = ()) -> list[dict[str, Any]]:
    """Run each check against its declared examples. Returns one result per example."""
    from casezero.baseline import Baseline
    from casezero.enrich import Enricher

    results = []
    for check in checks.checks:
        if not check.expect:
            results.append({"check": check.id, "example": 0, "ok": False, "reason": "no expect examples"})
            continue
        for number, example in enumerate(check.expect, 1):
            try:
                records = example.get("records") or []
                events = [_event(r, i) for i, r in enumerate(records)]
                domains = set(example.get("tenant_domains") or tenant_domains) or {
                    e.user.rsplit("@", 1)[1] for e in events if e.user and "@" in e.user}
                ctx = Context(events, Baseline(events, Enricher(events)), {d.lower() for d in domains})
                fired = len(run(check, ctx))
            except (ValueError, TypeError, KeyError) as exc:
                results.append({"check": check.id, "example": number, "ok": False, "reason": f"bad example: {exc}"})
                continue
            want = example.get("fires", True)
            ok = (fired > 0) == bool(want) if isinstance(want, bool) else fired == want
            results.append({"check": check.id, "example": number, "ok": ok, "fired": fired, "want": want,
                            "reason": "" if ok else f"expected {want!r}, got {fired} finding(s)"})
    return results
