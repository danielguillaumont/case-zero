"""What the attacker read, from MailItemsAccessed.

Exchange records two kinds of mailbox access:

* **Bind**: individual messages opened. The record names each message by
  InternetMessageId, so exposure is exact.
* **Sync**: a client downloaded a whole folder (Outlook desktop, or a script
  using a sync API). The record names folders, not messages, so every message
  in those folders has to be treated as exposed.

Exchange also throttles this auditing. After about 1,000 MailItemsAccessed
records for a mailbox in 24 hours, it writes one record marked
``IsThrottled`` and stops logging for a day. From then on the log understates
what was read, and the answer has to say so.
"""

from __future__ import annotations

import csv
import io
from typing import Any

from casezero.model import Event, Source

EXPOSURE_FIELDS = ["account", "access", "folder", "internet_message_id", "size_bytes", "time", "ip", "client", "event_id"]


def _iso(event: Event) -> str:
    return event.timestamp.isoformat().replace("+00:00", "Z")


def analyze(activity: list[Event]) -> dict[str, Any]:
    """Exposure for one account, from the events attributed to the attacker."""
    reads = [e for e in activity if e.source is Source.UNIFIED_AUDIT_LOG and e.operation == "MailItemsAccessed"]
    messages: dict[str, dict[str, Any]] = {}
    unnamed = 0
    synced: dict[str, dict[str, Any]] = {}
    throttled = [e for e in reads if e.details.get("throttled")]
    for event in reads:
        access = event.details.get("mail_access") or "bind"
        if access == "sync":
            for folder in event.details.get("mail_folders") or ["(folder not recorded)"]:
                synced.setdefault(folder, {"folder": folder, "first": _iso(event), "ip": event.ip,
                                           "client": event.details.get("client_info"), "event_id": event.event_id})
            continue
        for item in event.details.get("mail_items") or []:
            key = item.get("id")
            if not key:
                unnamed += 1
                continue
            messages.setdefault(key, {"id": key, "folder": item.get("folder"), "size": item.get("size"),
                                      "first": _iso(event), "ip": event.ip,
                                      "client": event.details.get("client_info"), "event_id": event.event_id})
        unnamed += max(0, (event.details.get("mail_items_total") or 0) - len(event.details.get("mail_items") or []))

    folders: dict[str, int] = {}
    for message in messages.values():
        folders[message["folder"] or "?"] = folders.get(message["folder"] or "?", 0) + 1
    parts = []
    if messages:
        top = ", ".join(f"{name} ({count})" for name, count in sorted(folders.items(), key=lambda kv: (-kv[1], kv[0]))[:4])
        parts.append(f"{len(messages)} message(s) opened individually, from {top}")
    if unnamed:
        parts.append(f"{unnamed} more without a message ID")
    if synced:
        parts.append(f"{len(synced)} folder(s) downloaded whole ({', '.join(sorted(synced)[:4])}); treat every message "
                     "in them as read")
    if throttled:
        parts.append(f"auditing was throttled at {_iso(throttled[0])}, so reads after that were not logged for 24 hours")
    if parts:
        answer = "; ".join(parts) + "."
    elif reads:
        answer = f"{len(reads)} mailbox read record(s) with no message or folder detail."
    else:
        answer = "No MailItemsAccessed records attributed to the attacker."
    return {
        "answer": answer[0].upper() + answer[1:],
        "messages": sorted(messages.values(), key=lambda m: (m["first"], m["id"])),
        "folders_synced": sorted(synced.values(), key=lambda f: (f["first"], f["folder"])),
        "message_folders": dict(sorted(folders.items())),
        "unnamed": unnamed,
        "throttled": bool(throttled),
        "records": len(reads),
        "evidence": [e.event_id for e in reads][:100],
    }


def exposure_csv(case: dict[str, Any]) -> str:
    from casezero.exports import _csv

    rows = []
    for account in case["accounts"]:
        read = account["answers"].get("read")
        if not read:
            continue
        for message in read["messages"]:
            rows.append({"account": account["user"], "access": "message opened", "folder": message["folder"],
                         "internet_message_id": message["id"], "size_bytes": message["size"], "time": message["first"],
                         "ip": message["ip"], "client": message["client"], "event_id": message["event_id"]})
        for folder in read["folders_synced"]:
            rows.append({"account": account["user"], "access": "folder downloaded", "folder": folder["folder"],
                         "internet_message_id": "", "size_bytes": "", "time": folder["first"], "ip": folder["ip"],
                         "client": folder["client"], "event_id": folder["event_id"]})
    return _csv(rows, EXPOSURE_FIELDS)
