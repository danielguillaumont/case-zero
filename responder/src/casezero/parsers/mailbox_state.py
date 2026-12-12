"""Point-in-time mailbox configuration: the inbox rules and forwarding in place now.

Audit logs only reach back 90 to 180 days, but an attacker's inbox rule keeps
working for years. These exports show what is configured at collection time,
whatever its age. Shapes recognized:

* ``Get-InboxRule | Export-Csv``: ``MailboxOwnerId``, ``Name``, ``ForwardTo``,
  ``RedirectTo``, ``MoveToFolder``, ``DeleteMessage``, ``SubjectContainsWords``...
* Microsoft-Extractor-Suite ``Get-MailboxRules`` (``UserName``, ``RuleName``,
  ``Description``...) and ``Get-MailboxRulesGraph`` (``UserPrincipalName``,
  ``RuleName``, ``RuleId``...).
* Microsoft Graph ``messageRule`` JSON with the owner's ``userPrincipalName``
  added, as ``case-zero collect`` writes it.
* ``Get-Mailbox | Export-Csv`` with ``ForwardingSmtpAddress``.

The records carry no time of their own, so ingest stamps them with the end of
the logs they were collected with (``SNAPSHOT``). Addresses are pulled out of
display forms such as ``"Name" [SMTP:a@b.example]``.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from casezero.model import Event, Provenance, Source, clean_str, clean_user, parse_timestamp

SOURCE = Source.MAILBOX_STATE
SNAPSHOT = datetime(9999, 12, 31, tzinfo=timezone.utc)  # replaced by ingest with the end of the logs
_ADDRESS = re.compile(r"[A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_RULE_KEYS = {"ForwardTo", "RedirectTo", "MoveToFolder", "DeleteMessage", "ForwardAsAttachmentTo", "CopyToFolder"}


def matches(record: dict[str, Any]) -> bool:
    if "ForwardingSmtpAddress" in record and ("UserPrincipalName" in record or "PrimarySmtpAddress" in record):
        return True
    if "MailboxOwnerId" in record and "Name" in record and _RULE_KEYS & record.keys():
        return True
    if "RuleName" in record and ("UserName" in record or "UserPrincipalName" in record):
        return True
    return isinstance(record.get("actions"), dict) and "displayName" in record and "userPrincipalName" in record


def addresses(value: Any) -> list[str]:
    """Every e-mail address in a field, whatever list or display form it uses."""
    if value is None:
        return []
    if isinstance(value, list):
        found: list[str] = []
        for item in value:
            if isinstance(item, dict):
                item = (item.get("emailAddress") or {}).get("address") if isinstance(item.get("emailAddress"), dict) else item.get("address")
            found.extend(addresses(item))
        return sorted(set(found))
    return sorted({match.lower() for match in _ADDRESS.findall(str(value))})


def _flag(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    text = str(value or "").strip().lower()
    return True if text == "true" else False if text == "false" else None


def _words(*values: Any) -> str:
    parts: list[str] = []
    for value in values:
        if isinstance(value, list):
            parts.extend(str(v) for v in value if v)
        elif value not in (None, ""):
            parts.append(str(value))
    return "; ".join(parts)[:1024]


def parse(record: dict[str, Any], provenance: Provenance) -> Event | str:
    if "ForwardingSmtpAddress" in record:
        return _mailbox(record, provenance)
    if isinstance(record.get("actions"), dict):
        return _graph_rule(record, provenance)
    return _csv_rule(record, provenance)


def _event(operation: str, user: str | None, details: dict[str, Any], provenance: Provenance, record_id: Any,
           when: Any = None) -> Event | str:
    if not user:
        return "no mailbox owner"
    details = {key: value for key, value in details.items() if value not in (None, "", [], {})}
    details["snapshot"] = True
    return Event(
        timestamp=parse_timestamp(when) or SNAPSHOT, source=SOURCE, operation=operation, user=user, ip=None,
        user_agent=None, application="Exchange", success=None, country=None,
        provenance=Provenance(file=provenance.file, locator=provenance.locator, record_sha256=provenance.record_sha256,
                              record_id=clean_str(record_id, 256)),
        details=details,
    )


def _owner(value: Any) -> str | None:
    found = addresses(value)
    return found[0] if found else clean_user(value)


def _csv_rule(record: dict[str, Any], provenance: Provenance) -> Event | str:
    owner = _owner(record.get("UserPrincipalName") or record.get("UserName") or record.get("MailboxOwnerId"))
    description = clean_str(record.get("Description"), 2048)
    lowered = (description or "").lower()
    delete = _flag(record.get("DeleteMessage") or record.get("Delete"))
    if delete is None and description:
        delete = "delete the message" in lowered or "delete it" in lowered
    mark_read = _flag(record.get("MarkAsRead"))
    if mark_read is None and description:
        mark_read = "mark the message as read" in lowered or "mark it as read" in lowered
    details = {
        "kind": "inbox_rule",
        "rule_name": clean_str(record.get("RuleName") or record.get("Name"), 256),
        "enabled": _flag(record.get("Enabled")),
        "forward_to": addresses(record.get("ForwardTo")),
        "redirect_to": addresses(record.get("RedirectTo")),
        "forward_as_attachment_to": addresses(record.get("ForwardAsAttachmentTo") or record.get("ForwardAsAttachment")),
        "move_to_folder": clean_str(record.get("MoveToFolder") or record.get("CopyToFolder"), 512),
        "delete": delete or _flag(record.get("PermanentDelete")) or None,
        "mark_as_read": mark_read,
        "words": _words(record.get("SubjectContainsWords"), record.get("SubjectOrBodyContainsWords"),
                        record.get("BodyContainsWords"), record.get("SubjectContains"), record.get("BodyContains")),
        "from": addresses(record.get("From")),
        "description": description,
    }
    return _event("InboxRuleState", owner, details, provenance, record.get("RuleId") or record.get("RuleIdentity")
                  or record.get("Identity"), record.get("WhenChanged"))


def _graph_rule(record: dict[str, Any], provenance: Provenance) -> Event | str:
    actions = record["actions"]
    conditions = record.get("conditions") if isinstance(record.get("conditions"), dict) else {}
    details = {
        "kind": "inbox_rule",
        "rule_name": clean_str(record.get("displayName"), 256),
        "enabled": _flag(record.get("isEnabled")),
        "forward_to": addresses(actions.get("forwardTo")),
        "redirect_to": addresses(actions.get("redirectTo")),
        "forward_as_attachment_to": addresses(actions.get("forwardAsAttachmentTo")),
        "move_to_folder": clean_str(record.get("moveToFolderName") or actions.get("moveToFolder"), 512),
        "delete": _flag(actions.get("delete")) or _flag(actions.get("permanentDelete")) or None,
        "mark_as_read": _flag(actions.get("markAsRead")),
        "words": _words(conditions.get("subjectContains"), conditions.get("bodyOrSubjectContains"),
                        conditions.get("bodyContains")),
        "from": addresses(conditions.get("fromAddresses")),
    }
    return _event("InboxRuleState", clean_user(record.get("userPrincipalName")), details, provenance, record.get("id"))


def _mailbox(record: dict[str, Any], provenance: Provenance) -> Event | str:
    forward = addresses(record.get("ForwardingSmtpAddress")) or addresses(record.get("ForwardingAddress"))
    if not forward and not clean_str(record.get("ForwardingAddress")):
        return _event("MailboxState", _owner(record.get("UserPrincipalName") or record.get("PrimarySmtpAddress")),
                      {"kind": "mailbox"}, provenance, record.get("ExchangeGuid") or record.get("Guid"))
    details = {
        "kind": "mailbox_forwarding",
        "forward_to": forward,
        "forwarding_recipient": clean_str(record.get("ForwardingAddress"), 512),
        "deliver_and_forward": _flag(record.get("DeliverToMailboxAndForward")),
    }
    return _event("MailboxForwardingState", _owner(record.get("UserPrincipalName") or record.get("PrimarySmtpAddress")),
                  details, provenance, record.get("ExchangeGuid") or record.get("Guid"))
