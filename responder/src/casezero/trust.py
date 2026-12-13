"""Can these logs be trusted? Signs that the evidence itself was switched off, edited or planted.

A verdict is only as good as the logs behind it, and the person who wrote
the logs may be the attacker. This module looks for what tampering leaves:

* **Auditing switched off** during the window (``evasion.audit_tampering``).
* **A mailbox that stops being audited**: an account whose mailbox records
  stop while its sign-ins carry on, the trace of a per-mailbox audit bypass.
* **Two versions of one record**: the same record ID with different content.
* **Impossible times**: records dated after the triage ran, or before the
  service existed.
* **Text aimed at AI tools** planted in the logs (``evasion.ai_injection``).
* **Silence next to the attacker**: a gap in a log source right where the
  attacker was active (from the coverage measurements).

It never changes a verdict. It says how far the evidence can be trusted, so a
"no evidence" from tampered logs is read for what it is.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from casezero.detections import Finding
from casezero.model import SIGNIN_SOURCES, Event, Source

EARLIEST = datetime(2010, 1, 1, tzinfo=timezone.utc)  # older than any Microsoft 365, Google or Okta audit record
FUTURE_SLACK = timedelta(hours=24)
QUIET_AFTER = timedelta(hours=48)
LEVELS = ("intact", "questionable", "tampered")
UNIQUE_IDS = {Source.ENTRA_SIGNIN, Source.ENTRA_AUDIT, Source.UNIFIED_AUDIT_LOG, Source.OKTA}


def _iso(moment: datetime | None) -> str | None:
    return moment.isoformat().replace("+00:00", "Z") if moment else None


def assess(events: list[Event], findings: list[Finding], window_notes: list[dict[str, str]],
           now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    issues: list[dict[str, Any]] = []

    def add(level: str, title: str, detail: str, evidence: list[str]) -> None:
        issues.append({"level": level, "title": title, "detail": detail, "evidence": evidence[:20]})

    for finding in sorted((f for f in findings if f.detection == "evasion.audit_tampering"), key=lambda f: f.timestamp):
        add("tampered", "Auditing was switched off", f"{finding.summary} ({_iso(finding.timestamp)})", finding.evidence)

    planted = [f for f in findings if f.detection == "evasion.ai_injection"]
    if planted:
        add("questionable", "Text aimed at AI tools was planted in the logs",
            f"{len(planted)} record(s) carry text written for an AI assistant rather than a person, for example "
            f"{planted[0].summary} Read any AI summary of this case with that in mind; Case Zero defangs this text "
            "before a model sees it.", [i for f in planted for i in f.evidence])

    # Two versions of one record.
    versions: dict[tuple[str, str], dict[str, Event]] = defaultdict(dict)
    for event in events:
        record_id = event.provenance.record_id
        # Only logs whose record IDs are unique per record; a message trace repeats its ID once per recipient.
        if record_id and event.source in UNIQUE_IDS:
            versions[(event.source.value, record_id)].setdefault(event.provenance.record_sha256, event)
    conflicts = [(key, list(found.values())) for key, found in versions.items() if len(found) > 1]
    if conflicts:
        (source, record_id), found = conflicts[0]
        add("tampered", "Records with two different contents",
            f"{len(conflicts)} record ID(s) appear with different content, for example {record_id} in {source} "
            f"({len(found)} versions). One of them was edited after it was logged, or the export was assembled by hand.",
            [e.event_id for _, found in conflicts[:5] for e in found])

    # Impossible times.
    future = [e for e in events if e.timestamp > now + FUTURE_SLACK]
    ancient = [e for e in events if e.timestamp < EARLIEST]
    if future:
        add("tampered", "Records dated in the future",
            f"{len(future)} record(s) are dated after this triage ran, the latest at {_iso(max(e.timestamp for e in future))}. "
            "A real log can't hold them.", [e.event_id for e in future])
    if ancient:
        add("questionable", "Records dated before the service existed",
            f"{len(ancient)} record(s) are dated before 2010, the earliest at {_iso(min(e.timestamp for e in ancient))}. "
            "A clock or a parser is wrong, or the records were made up.", [e.event_id for e in ancient])

    # A mailbox that stops being audited while its owner keeps signing in.
    mailbox: dict[str, list[Event]] = defaultdict(list)
    signins: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        if not event.user:
            continue
        if event.source is Source.UNIFIED_AUDIT_LOG and event.details.get("workload") == "Exchange":
            mailbox[event.user].append(event)
        elif event.source in SIGNIN_SOURCES and event.success and event.operation == "SignIn":
            signins[event.user].append(event)
    for user, records in sorted(mailbox.items()):
        days = {e.timestamp.date() for e in records}
        if len(records) < 20 or len(days) < 3:
            continue
        last = max(e.timestamp for e in records)
        later = [e for e in signins.get(user, []) if e.timestamp > last + QUIET_AFTER]
        if len({e.timestamp.date() for e in later}) >= 2 and len(later) >= 5:
            add("questionable", "A mailbox went quiet while its owner kept signing in",
                f"{user}: mailbox records stop at {_iso(last)} after {len(records)} records over {len(days)} days, but "
                f"{len(later)} successful sign-ins follow on {len({e.timestamp.date() for e in later})} days. Mailbox "
                "auditing may have been turned off or bypassed for this account.",
                [e.event_id for e in later[:5]])

    for note in window_notes:
        if "next to the attacker's activity" in note.get("detail", ""):
            add("questionable", note["topic"], note["detail"], [])

    level = max((LEVELS.index(i["level"]) for i in issues), default=0)
    headline = {
        "intact": "No sign that the logs were switched off, edited or planted.",
        "questionable": "Parts of the evidence may be incomplete. Read the items below before relying on a negative answer.",
        "tampered": "The evidence shows tampering. Treat silence after it as unknown, not innocent.",
    }[LEVELS[level]]
    return {"level": LEVELS[level], "headline": headline, "issues": issues}
