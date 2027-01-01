"""Microsoft 365 Unified Audit Log.

Accepted shapes:

* Purview / Search-UnifiedAuditLog rows (CSV or JSON) that wrap the event in
  an ``AuditData`` JSON string, with ``CreationDate`` and ``Operations`` or
  ``Operation`` columns.
* Bare AuditData objects, as written by Microsoft-Extractor-Suite and the
  Management Activity API (``CreationTime``, ``Operation``, ``RecordType``).
"""

from __future__ import annotations

import json
import sys
from typing import Any

from casezero.model import Event, Provenance, Source, clean_ip, clean_str, clean_user, parse_timestamp, token_key
from casezero.parsers._util import bounded, first, name_value_pairs

SOURCE = Source.UNIFIED_AUDIT_LOG

_SUCCESS = {"succeeded", "success", "true", "partiallysucceeded"}
_FAILURE = {"failed", "failure", "false"}


def matches(record: dict[str, Any]) -> bool:
    if "AuditData" in record and ("CreationDate" in record or "RecordType" in record):
        return True
    return "CreationTime" in record and "Operation" in record and "RecordType" in record


def _audit_data(record: dict[str, Any]) -> dict[str, Any] | None:
    if "AuditData" not in record:
        return record
    raw = record["AuditData"]
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            return None
        return parsed if isinstance(parsed, dict) else None
    return None


def parse(record: dict[str, Any], provenance: Provenance) -> Event | str:
    """Return an Event, or a reason string when the record cannot be used."""
    audit = _audit_data(record)
    if audit is None:
        return "AuditData is not a JSON object"

    timestamp = parse_timestamp(first(audit, "CreationTime")) or parse_timestamp(first(record, "CreationDate"))
    if timestamp is None:
        return "no parseable CreationTime"
    operation = clean_str(first(audit, "Operation") or first(record, "Operations", "Operation"), 256)
    if not operation:
        return "no Operation"

    extended = name_value_pairs(audit.get("ExtendedProperties"))
    device = name_value_pairs(audit.get("DeviceProperties"))
    parameters = name_value_pairs(audit.get("Parameters"))

    status = clean_str(first(audit, "ResultStatus"), 64)
    success = None
    if status:
        lowered = status.lower()
        success = True if lowered in _SUCCESS else False if lowered in _FAILURE else None

    user_agent = clean_str(first(audit, "UserAgent") or extended.get("UserAgent") or first(audit, "ClientInfoString"))
    application = clean_str(first(audit, "Workload", "AppId", "ApplicationId"), 256)

    access = audit.get("AppAccessContext")
    access = access if isinstance(access, dict) else {}
    details: dict[str, Any] = {
        "workload": clean_str(audit.get("Workload"), 128),
        "record_type": audit.get("RecordType"),
        "object_id": clean_str(audit.get("ObjectId")),
        "client_info": clean_str(audit.get("ClientInfoString")),
        # Exchange, SharePoint and Teams nest the sign-in session and the token in AppAccessContext.
        "session_id": clean_str(first(access, "AADSessionId", "SessionID", "SessionId") or audit.get("SessionId"), 128),
        "token_id": token_key(access.get("UniqueTokenId")),
        "logon_type": audit.get("LogonType"),
        "mailbox_owner": clean_user(audit.get("MailboxOwnerUPN")),
        "result_status": status,
        "app_id": clean_str(first(audit, "AppId", "ClientAppId"), 64),
    }
    if parameters:
        details["parameters"] = bounded(parameters)
    if extended:
        details["extended"] = bounded(extended)
    if device:
        details["device"] = bounded(device)
    for key in ("Folders", "OperationProperties", "AffectedItems", "Item", "SourceFileName", "SiteUrl", "Target",
                "FlowConnectorNames", "FlowDetailsUrl",
                # Microsoft Teams: who was in a chat, and whether anyone came from another tenant.
                "Members", "ParticipantInfo", "CommunicationType", "ChatName", "ChatThreadId",
                # What Copilot was asked to open on the user's behalf.
                "CopilotEventData"):
        if key in audit:
            details[key[0].lower() + key[1:]] = bounded(audit[key])
    if operation == "MailItemsAccessed":
        details.pop("folders", None)  # replaced by the compact, uncapped fields below
        details.pop("operationProperties", None)
        details.update(_mail_access(audit))
    details = {key: value for key, value in details.items() if value not in (None, "", {}, [])}

    return Event(
        timestamp=timestamp,
        source=SOURCE,
        operation=operation,
        user=clean_user(first(audit, "UserId") or first(record, "UserIds", "UserId")),
        ip=clean_ip(first(audit, "ClientIP", "ClientIPAddress", "ActorIpAddress")),
        user_agent=user_agent,
        application=application,
        success=success,
        country=None,
        provenance=Provenance(
            file=provenance.file,
            locator=provenance.locator,
            record_sha256=provenance.record_sha256,
            record_id=clean_str(first(audit, "Id") or first(record, "RecordId", "Identity"), 128),
        ),
        details=details,
    )


MAX_MAIL_ITEMS = 5000


def _mail_access(audit: dict[str, Any]) -> dict[str, Any]:
    """The messages and folders one MailItemsAccessed record covers, kept compact and complete.

    ``Folders`` can exceed the generic detail cap on a busy mailbox, so the
    message IDs are pulled out here rather than kept as raw structure.
    """
    items: list[dict[str, Any]] = []
    folders: list[str] = []
    total = 0
    for folder in audit.get("Folders") or []:
        if not isinstance(folder, dict):
            continue
        path = sys.intern(clean_str(folder.get("Path"), 512) or "?")
        folders.append(path)
        for item in folder.get("FolderItems") or []:
            if not isinstance(item, dict):
                continue
            total += 1
            if len(items) < MAX_MAIL_ITEMS:
                entry = {"folder": path, "id": clean_str(item.get("InternetMessageId"), 998)}
                if isinstance(item.get("SizeInBytes"), int):
                    entry["size"] = item["SizeInBytes"]
                items.append(entry)
    props = name_value_pairs(audit.get("OperationProperties"))
    access = clean_str(props.get("MailAccessType"), 16)
    return {
        "mail_access": access.lower() if access else None,
        "mail_folders": folders[:500],
        "mail_items": items,
        "mail_items_total": total,
        "throttled": str(props.get("IsThrottled", "")).lower() == "true" or None,
        "operation_count": audit.get("OperationCount") if isinstance(audit.get("OperationCount"), int) else None,
    }
