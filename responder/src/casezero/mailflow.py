"""Who received the attacker's mail.

The audit log records that a compromised mailbox sent a message, but not to
whom. The message trace records every recipient. This module joins the two:
by InternetMessageId when the audit record carries one, otherwise by sender,
subject and a short time window, taking each traced message at most once so
three identical fraud emails map to three traced messages.
"""

from __future__ import annotations

import re
from datetime import timedelta
from typing import Any

from casezero.model import Event, Source

BEFORE = timedelta(minutes=2)
AFTER = timedelta(minutes=15)
SEND_OPERATIONS = ("Send", "SendAs", "SendOnBehalf")
_PREFIX = re.compile(r"^\s*((re|fw|fwd|aw|wg|tr|sv)\s*:\s*)+", re.IGNORECASE)


def _subject(text: Any) -> str:
    return _PREFIX.sub("", str(text or "")).strip().lower()


def _item(event: Event) -> dict[str, Any]:
    item = event.details.get("item")
    return item if isinstance(item, dict) else {}


def _iso(event: Event) -> str:
    return event.timestamp.isoformat().replace("+00:00", "Z")


def _traced_messages(traces: list[Event]) -> list[dict[str, Any]]:
    """Group per-recipient trace rows into messages."""
    grouped: dict[tuple, dict[str, Any]] = {}
    for event in traces:
        key = (event.user, event.details.get("message_id") or event.event_id)
        message = grouped.setdefault(key, {"sender": event.user, "message_id": event.details.get("message_id"),
                                           "subject": event.details.get("subject"), "time": event.timestamp,
                                           "recipients": {}, "events": []})
        message["time"] = min(message["time"], event.timestamp)
        message["events"].append(event.event_id)
        for recipient in event.details.get("recipients", []):
            message["recipients"].setdefault(recipient["address"], recipient.get("status"))
    return sorted(grouped.values(), key=lambda m: (m["time"], m["message_id"] or ""))


def match(sends: list[Event], events: list[Event], tenant_domains: set[str]) -> list[dict[str, Any]]:
    """For each attacker send, the traced recipients (empty when no trace row matches)."""
    traces = [e for e in events if e.source is Source.MESSAGE_TRACE]
    messages = _traced_messages(traces)
    by_id = {m["message_id"].lower(): m for m in messages if m["message_id"]}
    used: set[int] = set()
    results = []
    for send in sorted(sends, key=lambda e: (e.timestamp, e.event_id)):
        item = _item(send)
        found, how = None, None
        wanted = str(item.get("InternetMessageId") or "").lower()
        if wanted and wanted in by_id and id(by_id[wanted]) not in used:
            found, how = by_id[wanted], "message ID"
        else:
            subject = _subject(item.get("Subject"))
            for message in messages:
                if id(message) in used or message["sender"] != send.user:
                    continue
                if not send.timestamp - BEFORE <= message["time"] <= send.timestamp + AFTER:
                    continue
                if subject and _subject(message["subject"]) != subject:
                    continue
                found, how = message, "sender, subject and time"
                break
        if found:
            used.add(id(found))
        recipients = []
        for address, status in sorted((found or {"recipients": {}})["recipients"].items()):
            domain = address.rsplit("@", 1)[-1]
            recipients.append({"address": address, "status": status, "internal": domain in tenant_domains})
        results.append({
            "event_id": send.event_id, "sender": send.user, "time": _iso(send),
            "subject": item.get("Subject") or (found or {}).get("subject"), "matched_by": how,
            "trace_evidence": (found or {}).get("events", [])[:50], "recipients": recipients,
        })
    return results


def notify_list(matched: list[dict[str, Any]], verdicts: dict[str, str]) -> list[dict[str, Any]]:
    """One row per recipient across every attacker message: the people to warn."""
    people: dict[str, dict[str, Any]] = {}
    for message in matched:
        for recipient in message["recipients"]:
            row = people.setdefault(recipient["address"], {
                "address": recipient["address"], "internal": recipient["internal"], "messages": 0, "first": message["time"],
                "subjects": [], "senders": [], "statuses": [], "evidence": [],
                "compromised": verdicts.get(recipient["address"]) in ("confirmed", "likely"),
            })
            row["messages"] += 1
            row["first"] = min(row["first"], message["time"])
            for key, value in (("subjects", message["subject"]), ("senders", message["sender"]), ("statuses", recipient["status"])):
                if value and value not in row[key]:
                    row[key].append(value)
            row["evidence"] = (row["evidence"] + [message["event_id"]] + message["trace_evidence"][:2])[:20]
    return sorted(people.values(), key=lambda r: (r["internal"], r["first"], r["address"]))
