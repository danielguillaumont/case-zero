"""Entra ID audit logs (Microsoft Graph ``directoryAudit`` objects)."""

from __future__ import annotations

from typing import Any

from casezero.model import Event, Provenance, Source, clean_ip, clean_str, clean_user, parse_timestamp
from casezero.parsers._util import bounded, name_value_pairs

SOURCE = Source.ENTRA_AUDIT
MAX_TARGETS = 20


def matches(record: dict[str, Any]) -> bool:
    return "activityDateTime" in record and "activityDisplayName" in record


def _targets(record: dict[str, Any]) -> list[dict[str, Any]]:
    targets = record.get("targetResources")
    if not isinstance(targets, list):
        return []
    result = []
    for target in targets[:MAX_TARGETS]:
        if not isinstance(target, dict):
            continue
        modified = target.get("modifiedProperties")
        entry = {
            "type": clean_str(target.get("type"), 64),
            "id": clean_str(target.get("id"), 64),
            "name": clean_str(target.get("displayName"), 256),
            "upn": clean_user(target.get("userPrincipalName")),
        }
        if isinstance(modified, list) and modified:
            entry["modified"] = bounded(
                [
                    {
                        "name": clean_str(item.get("displayName"), 128),
                        "old": clean_str(item.get("oldValue"), 4096),
                        "new": clean_str(item.get("newValue"), 4096),
                    }
                    for item in modified
                    if isinstance(item, dict)
                ]
            )
        result.append({key: value for key, value in entry.items() if value not in (None, "")})
    return result


def parse(record: dict[str, Any], provenance: Provenance) -> Event | str:
    timestamp = parse_timestamp(record.get("activityDateTime"))
    if timestamp is None:
        return "no parseable activityDateTime"
    operation = clean_str(record.get("activityDisplayName"), 256)
    if not operation:
        return "no activityDisplayName"

    initiated = record.get("initiatedBy") if isinstance(record.get("initiatedBy"), dict) else {}
    by_user = initiated.get("user") if isinstance(initiated.get("user"), dict) else {}
    by_app = initiated.get("app") if isinstance(initiated.get("app"), dict) else {}
    targets = _targets(record)
    additional = name_value_pairs(record.get("additionalDetails"))

    actor = clean_user(by_user.get("userPrincipalName") or by_user.get("id"))
    if actor is None:  # app-initiated changes are attributed to the user they touched
        actor = next((target["upn"] for target in targets if target.get("upn")), None)

    result = clean_str(record.get("result"), 32)
    details = {
        "category": clean_str(record.get("category"), 64),
        "logged_by": clean_str(record.get("loggedByService"), 128),
        "result_reason": clean_str(record.get("resultReason")),
        "initiated_by_app": clean_str(by_app.get("displayName"), 256),
        "initiated_by_user": clean_user(by_user.get("userPrincipalName")),
        "targets": targets,
        "additional": bounded(additional) if additional else None,
        "correlation_id": clean_str(record.get("correlationId"), 64),
    }
    return Event(
        timestamp=timestamp,
        source=SOURCE,
        operation=operation,
        user=actor,
        ip=clean_ip(by_user.get("ipAddress")),
        user_agent=clean_str(additional.get("User-Agent") or additional.get("User Agent")),
        application=clean_str(by_app.get("displayName"), 256),
        success=None if result is None else result.lower() == "success",
        country=None,
        provenance=Provenance(
            file=provenance.file,
            locator=provenance.locator,
            record_sha256=provenance.record_sha256,
            record_id=clean_str(record.get("id"), 128),
        ),
        details={key: value for key, value in details.items() if value not in (None, "", [], {})},
    )
