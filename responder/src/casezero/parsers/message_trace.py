"""Exchange Online message trace exports.

Two shapes are recognized:

* ``Get-MessageTraceV2`` (or the classic ``Get-MessageTrace``) piped to
  ``Export-Csv``, or the Exchange admin center download: one row per
  recipient, with ``Received``, ``SenderAddress``, ``RecipientAddress``,
  ``Subject``, ``Status``, ``MessageId`` and ``FromIP``.
* The historical search report (CSV): one row per message, with every
  recipient and its status packed into ``recipient_status`` as
  ``address##Event, Event;address##Event``.

The sender becomes the event's user. The sending IP is kept in the details
rather than as the event IP, because for inbound mail it belongs to someone
else's server and must never teach a baseline what is "normal".
"""

from __future__ import annotations

from typing import Any

from casezero.model import Event, Provenance, Source, clean_str, clean_user, parse_timestamp
from casezero.parsers._util import first

SOURCE = Source.MESSAGE_TRACE
MAX_RECIPIENTS = 500


def matches(record: dict[str, Any]) -> bool:
    if "SenderAddress" in record and "RecipientAddress" in record and ("Received" in record or "Date" in record):
        return True
    return "sender_address" in record and "recipient_status" in record and "origin_timestamp_utc" in record


def _historical_recipients(text: str) -> list[dict[str, str | None]]:
    recipients = []
    for part in text.split(";"):
        address, _, status = part.partition("##")
        address = clean_user(address)
        if address:
            recipients.append({"address": address, "status": clean_str(status, 128)})
    return recipients[:MAX_RECIPIENTS]


def parse(record: dict[str, Any], provenance: Provenance) -> Event | str:
    if "recipient_status" in record:
        timestamp = parse_timestamp(record.get("origin_timestamp_utc"))
        sender = clean_user(record.get("sender_address"))
        recipients = _historical_recipients(str(record.get("recipient_status") or ""))
        subject = clean_str(record.get("message_subject"), 512)
        message_id = clean_str(record.get("message_id"), 998)
        from_ip = clean_str(record.get("original_client_ip"), 64)
        direction = clean_str(record.get("directionality"), 32)
        size = record.get("total_bytes")
    else:
        timestamp = parse_timestamp(first(record, "Received", "Date"))
        sender = clean_user(record.get("SenderAddress"))
        recipients = [{"address": clean_user(record.get("RecipientAddress")),
                       "status": clean_str(record.get("Status"), 128)}]
        subject = clean_str(record.get("Subject"), 512)
        message_id = clean_str(record.get("MessageId"), 998)
        from_ip = clean_str(record.get("FromIP"), 64)
        direction = None
        size = record.get("Size")
    if timestamp is None:
        return "message trace row without a readable time"
    recipients = [r for r in recipients if r["address"]]
    if not sender or not recipients:
        return "message trace row without a sender or recipient"
    try:
        size = int(size) if size not in (None, "") else None
    except (TypeError, ValueError, OverflowError):
        size = None
    details = {"recipients": recipients, "subject": subject, "message_id": message_id, "from_ip": from_ip,
               "direction": direction, "size": size,
               "trace_id": clean_str(first(record, "MessageTraceId", "network_message_id"), 64)}
    return Event(
        timestamp=timestamp,
        source=SOURCE,
        operation="MessageTrace",
        user=sender,
        ip=None,
        user_agent=None,
        application="Exchange Online mail flow",
        success=None,
        country=None,
        provenance=Provenance(file=provenance.file, locator=provenance.locator,
                              record_sha256=provenance.record_sha256, record_id=details["trace_id"]),
        details={key: value for key, value in details.items() if value not in (None, "", [])},
    )
