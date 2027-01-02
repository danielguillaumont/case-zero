"""Google Workspace audit activity.

Accepted shapes:

* Admin SDK Reports API ``activities.list`` items (``kind: audit#activity``),
  as returned by the API, written by ``case-zero collect --platform google``
  or saved from the API explorer, for the ``login``, ``user_accounts``,
  ``token`` and ``admin`` applications.
* GAM ``report`` CSV output, where each row is one event with ``id.time``,
  ``actor.email``, ``ipAddress``, ``name`` and one column per parameter.

One Reports API item can hold several events. Each event becomes its own
normalized event, with the item's record ID plus the event's position.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from collections.abc import Collection
from typing import Any

from casezero.model import Event, Provenance, Source, clean_ip, clean_str, clean_user, parse_timestamp
from casezero.parsers._util import bounded

SOURCE = Source.GOOGLE_AUDIT  # the registry key; login events are re-labelled below
SOURCES = {"login": Source.GOOGLE_LOGIN, "user_accounts": Source.GOOGLE_AUDIT, "token": Source.GOOGLE_AUDIT,
           "admin": Source.GOOGLE_AUDIT}

# Events where Google itself says the account is at risk. Their user is the affected address, not the actor.
WARNINGS = {
    "suspicious_login", "suspicious_login_less_secure_app", "suspicious_programmatic_login",
    "account_disabled_hijacked", "user_signed_out_due_to_suspicious_session_cookie", "gov_attack_warning",
    "account_disabled_password_leak", "account_disabled_spamming", "account_disabled_spamming_through_relay",
    "account_disabled_generic",
}
MAX_EVENTS = 50


def _known(value: Any, names: Collection[str]) -> bool:
    """Set membership that a list or dict from a hostile export can't crash."""
    return isinstance(value, str) and value in names


def matches(record: dict[str, Any]) -> bool:
    ident = record.get("id")
    if isinstance(ident, dict) and isinstance(record.get("events"), list):
        return _known(ident.get("applicationName"), SOURCES)
    if "id.time" in record and "actor.email" in record and record.get("name"):
        app = record.get("id.applicationName")
        return _known(app, SOURCES) or (app in (None, "") and _known(record.get("name"), _LOGIN_NAMES))
    return False


_LOGIN_NAMES = {"login_success", "login_failure", "login_challenge", "login_verification", "logout"} | WARNINGS


def parse(record: dict[str, Any], provenance: Provenance) -> list[Event] | str:
    if isinstance(record.get("id"), dict):
        return _parse_api(record, provenance)
    return _parse_gam(record, provenance)


def _timestamp(value: Any) -> datetime | None:
    text = clean_str(value, 64)
    if text and text.isdigit():  # epoch seconds or microseconds
        number = int(text)
        seconds = number / 1_000_000 if number > 10**12 else number
        try:
            return datetime.fromtimestamp(seconds, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    return parse_timestamp(text)


def _value(parameter: dict[str, Any]) -> Any:
    for key in ("value", "boolValue", "intValue", "multiValue", "multiIntValue"):
        if key in parameter:
            return parameter[key]
    return None


def _parameters(event: dict[str, Any]) -> dict[str, Any]:
    params: dict[str, Any] = {}
    raw = event.get("parameters")
    if not isinstance(raw, list):
        return params
    for item in raw[:200]:
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            value = _value(item)
            if value is not None:
                params[item["name"][:128]] = value
    return params


def _parse_api(record: dict[str, Any], provenance: Provenance) -> list[Event] | str:
    ident = record["id"]
    app = ident.get("applicationName")
    timestamp = _timestamp(ident.get("time"))
    if timestamp is None:
        return "no parseable id.time"
    events = [e for e in record["events"] if isinstance(e, dict) and isinstance(e.get("name"), str)]
    if not events:
        return "activity has no named events"
    actor = record.get("actor") if isinstance(record.get("actor"), dict) else {}
    network = record.get("networkInfo") if isinstance(record.get("networkInfo"), dict) else {}
    asns = network.get("ipAsn") if isinstance(network.get("ipAsn"), list) else []
    base = {
        "app": app,
        "actor": actor.get("email"),
        "ip": record.get("ipAddress"),
        "asn": asns[0] if asns else None,
        "country": network.get("regionCode"),
        "record_id": clean_str(ident.get("uniqueQualifier"), 128),
        "caller_type": actor.get("callerType"),
    }
    out = []
    for index, event in enumerate(events[:MAX_EVENTS]):
        out.append(_event(base, event["name"], clean_str(event.get("type"), 64), _parameters(event), timestamp,
                          provenance, index if len(events) > 1 else None))
    return out


def _parse_gam(record: dict[str, Any], provenance: Provenance) -> list[Event] | str:
    timestamp = _timestamp(record.get("id.time"))
    if timestamp is None:
        return "no parseable id.time"
    name = str(record["name"])
    app = record.get("id.applicationName") or ("login" if name in _LOGIN_NAMES else None)
    if not _known(app, SOURCES):
        return f"unsupported Google application {app!r}"
    skip = {"id.time", "actor.email", "actor.profileId", "actor.callerType", "id.applicationName", "id.customerId",
            "id.uniqueQualifier", "ipAddress", "name", "type", "kind", "etag", "ownerDomain"}
    params = {k[:128]: v for k, v in record.items() if k not in skip and v not in (None, "")}
    for key in ("scope", "login_challenge_method"):  # GAM joins multi-values with spaces
        if isinstance(params.get(key), str):
            params[key] = params[key].split()
    base = {
        "app": app, "actor": record.get("actor.email"), "ip": record.get("ipAddress"), "asn": None, "country": None,
        "record_id": clean_str(record.get("id.uniqueQualifier"), 128), "caller_type": record.get("actor.callerType"),
    }
    return [_event(base, name, clean_str(record.get("type"), 64), params, timestamp, provenance, None)]


def _listify(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(v) for v in value if v not in (None, "")]
    return [str(value)] if value not in (None, "") else []


def _event(base: dict[str, Any], name: str, kind: str | None, params: dict[str, Any], timestamp: datetime,
           provenance: Provenance, index: int | None) -> Event:
    app = base["app"]
    name = name[:128]
    user = clean_user(base["actor"])
    operation = name
    success: bool | None = None
    application = "Google Workspace"
    details: dict[str, Any] = {"google_app": app, "event_type": kind, "event_name": name,
                               "caller_type": clean_str(base["caller_type"], 32)}
    if app == "login":
        details["login_type"] = clean_str(params.get("login_type"), 64)
        methods = _listify(params.get("login_challenge_method"))
        details["mfa_method"] = ", ".join(methods)[:128] or None
        details["is_suspicious"] = params.get("is_suspicious")
        if name in ("login_success", "login_failure"):
            operation, success = "SignIn", name == "login_success"
            details["failure_reason"] = clean_str(params.get("login_failure_type"), 128)
        elif name in WARNINGS:
            operation = "GoogleAccountWarning"
            user = clean_user(params.get("affected_email_address")) or user
        elif name in ("login_challenge", "login_verification"):
            operation = "SignInChallenge"
            status = str(params.get("login_challenge_status") or "").lower()
            details["challenge_passed"] = ("pass" in status) if status else None
            details["second_factor"] = params.get("is_second_factor")
    elif app == "user_accounts":
        if name == "email_forwarding_out_of_domain":
            details["forward_to"] = clean_str(params.get("email_forwarding_destination_address"), 320)
    elif app == "token":
        application = clean_str(params.get("app_name"), 256) or "OAuth app"
        details["app_id"] = clean_str(params.get("client_id"), 256)
        details["client_type"] = clean_str(params.get("client_type"), 64)
        details["scopes"] = [s[:256] for s in _listify(params.get("scope"))][:100]
        operation = f"token.{name}"
    else:  # admin: keep the parameters, the admin is the actor
        details["target_user"] = clean_user(params.get("USER_EMAIL"))
        details["setting"] = clean_str(params.get("SETTING_NAME"), 256)
        details["new_value"] = clean_str(params.get("NEW_VALUE"), 1024)
    details["parameters"] = bounded(params)
    record_hash = provenance.record_sha256
    record_id = base["record_id"]
    if index is not None:
        record_hash = hashlib.sha256(f"{record_hash}:{index}".encode()).hexdigest()
        record_id = f"{record_id}:{index}" if record_id else None
    asn = base["asn"]
    try:
        asn = int(asn) if asn not in (None, "") else None
    except (TypeError, ValueError, OverflowError):
        asn = None
    details["asn"] = asn
    return Event(
        timestamp=timestamp,
        source=SOURCES[app],
        operation=operation,
        user=user,
        ip=clean_ip(base["ip"]),
        user_agent=None,
        application=application,
        success=success,
        country=clean_str(base["country"], 8),
        provenance=Provenance(file=provenance.file, locator=provenance.locator, record_sha256=record_hash,
                              record_id=record_id),
        details={key: value for key, value in details.items() if value not in (None, "", [])},
    )
