"""Okta System Log.

Accepted shapes:

* ``LogEvent`` objects from ``/api/v1/logs`` (JSON array or NDJSON), as
  written by the API, Okta's log streaming, or ``case-zero`` itself.
* The flattened CSV the Okta admin console and most SIEM exports produce, with
  dotted column names such as ``eventType``, ``published``,
  ``actor.alternateId``, ``client.ipAddress`` and ``outcome.result``.

When Okta is the identity provider for Microsoft 365, the phishing, the push
spam and the new factor happen here, not in Entra. Sign-ins land in the same
model as Entra and Google sign-ins, so the baseline and the sign-in checks
see them alongside the mailbox activity they lead to.
"""

from __future__ import annotations

from typing import Any

from casezero.model import Event, Provenance, Source, clean_ip, clean_str, clean_user, parse_timestamp

SOURCE = Source.OKTA

OPERATIONS = {
    "user.session.start": "SignIn",
    "user.authentication.auth_via_mfa": "MfaVerify",
    "user.authentication.verify": "MfaVerify",
    "user.mfa.okta_verify.deny_push": "MfaPushDenied",
    "system.push.send_factor_verify_push": "MfaPushSent",
    "user.mfa.factor.activate": "MfaFactorAdded",
    "user.mfa.factor.deactivate": "MfaFactorRemoved",
    "user.mfa.factor.reset_all": "MfaFactorsReset",
    "user.account.reset_password": "PasswordReset",
    "user.account.update_password": "PasswordChange",
    "user.authentication.sso": "SSO",
    "security.threat.detected": "OktaThreat",
    "user.session.end": "SignOut",
    "user.session.clear": "SessionsRevoked",
}

# Okta gives country names; the rest of Case Zero uses ISO codes. Unknown names are left out rather than guessed.
COUNTRIES = {
    "united states": "US", "canada": "CA", "united kingdom": "GB", "netherlands": "NL", "germany": "DE",
    "france": "FR", "brazil": "BR", "singapore": "SG", "russia": "RU", "russian federation": "RU", "nigeria": "NG",
    "vietnam": "VN", "viet nam": "VN", "romania": "RO", "ukraine": "UA", "india": "IN", "china": "CN", "japan": "JP",
    "australia": "AU", "ireland": "IE", "spain": "ES", "italy": "IT", "poland": "PL", "sweden": "SE", "mexico": "MX",
    "south africa": "ZA", "turkey": "TR", "türkiye": "TR", "indonesia": "ID", "philippines": "PH", "pakistan": "PK",
    "hong kong": "HK", "south korea": "KR", "korea, republic of": "KR", "israel": "IL", "switzerland": "CH",
    "belgium": "BE", "austria": "AT", "norway": "NO", "denmark": "DK", "finland": "FI", "portugal": "PT",
    "czechia": "CZ", "czech republic": "CZ", "argentina": "AR", "colombia": "CO", "chile": "CL", "egypt": "EG",
    "united arab emirates": "AE", "saudi arabia": "SA", "malaysia": "MY", "thailand": "TH", "new zealand": "NZ",
    "iran": "IR", "north korea": "KP", "bulgaria": "BG", "moldova": "MD", "lithuania": "LT", "latvia": "LV",
    "estonia": "EE", "kenya": "KE", "ghana": "GH", "morocco": "MA",
}


def _flat(record: dict[str, Any], path: str) -> Any:
    """Read ``a.b.c`` from nested objects, or from a flattened CSV column of that name."""
    if path in record:
        return record[path]
    value: Any = record
    for part in path.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(part)
    return value


def matches(record: dict[str, Any]) -> bool:
    event_type = record.get("eventType")
    if not isinstance(event_type, str) or "." not in event_type:
        return False
    return "published" in record and (isinstance(record.get("actor"), dict) or "actor.alternateId" in record)


def _country(value: Any) -> str | None:
    text = clean_str(value, 64)
    if not text:
        return None
    if len(text) == 2 and text.isalpha():
        return text.upper()
    return COUNTRIES.get(text.lower())


def _int(value: Any) -> int | None:
    try:
        return int(value) if value not in (None, "") else None
    except (TypeError, ValueError, OverflowError):
        return None


def _bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.lower() in ("true", "false"):
        return value.lower() == "true"
    return None


def _targets(record: dict[str, Any]) -> list[dict[str, Any]]:
    targets = record.get("target")
    if not isinstance(targets, list):
        return []
    return [{"type": clean_str(t.get("type"), 64), "name": clean_str(t.get("displayName"), 256),
             "id": clean_str(t.get("alternateId") or t.get("id"), 256)}
            for t in targets[:20] if isinstance(t, dict)]


def parse(record: dict[str, Any], provenance: Provenance) -> Event | str:
    timestamp = parse_timestamp(record.get("published"))
    if timestamp is None:
        return "no parseable published time"
    event_type = clean_str(record["eventType"], 128) or ""
    result = (clean_str(_flat(record, "outcome.result"), 32) or "").upper()
    success = True if result in ("SUCCESS", "ALLOW") else False if result in ("FAILURE", "DENY") else None
    if event_type == "user.mfa.okta_verify.deny_push":
        success = False
    debug = _flat(record, "debugContext.debugData")
    debug = debug if isinstance(debug, dict) else {}
    targets = _targets(record)
    app = next((t["name"] for t in targets if t["type"] == "AppInstance" and t["name"]), None)
    risk = clean_str(debug.get("risk") or _flat(record, "debugContext.debugData.risk"), 512)
    details = {
        "event_type": event_type,
        "outcome": result or None,
        "failure_reason": clean_str(_flat(record, "outcome.reason"), 256),
        "asn": _int(_flat(record, "securityContext.asNumber")),
        "asn_org": clean_str(_flat(record, "securityContext.asOrg"), 256),
        "is_proxy": _bool(_flat(record, "securityContext.isProxy")),
        "factor": clean_str(debug.get("factor") or _flat(record, "debugContext.debugData.factor"), 64),
        "risk": risk,
        "risk_level": ("HIGH" if risk and "level=high" in risk.lower().replace(" ", "") else
                       "MEDIUM" if risk and "level=medium" in risk.lower().replace(" ", "") else None),
        "threat_suspected": _bool(debug.get("threatSuspected") or _flat(record, "debugContext.debugData.threatSuspected")),
        "behaviors": clean_str(debug.get("behaviors") or _flat(record, "debugContext.debugData.behaviors"), 512),
        "session_id": clean_str(_flat(record, "authenticationContext.externalSessionId"), 128),
        "credential_type": clean_str(_flat(record, "authenticationContext.credentialType"), 64),
        "device_id": clean_str(_flat(record, "device.id"), 128),
        "device_os": clean_str(_flat(record, "client.userAgent.os"), 128),
        "device_browser": clean_str(_flat(record, "client.userAgent.browser"), 128),
        "city": clean_str(_flat(record, "client.geographicalContext.city"), 128),
        "targets": targets or None,
        "message": clean_str(record.get("displayMessage"), 256),
    }
    return Event(
        timestamp=timestamp,
        source=SOURCE,
        operation=OPERATIONS.get(event_type, event_type),
        user=clean_user(_flat(record, "actor.alternateId")),
        ip=clean_ip(_flat(record, "client.ipAddress")),
        user_agent=clean_str(_flat(record, "client.userAgent.rawUserAgent")),
        application=app or "Okta",
        success=success,
        country=_country(_flat(record, "client.geographicalContext.country")),
        provenance=Provenance(file=provenance.file, locator=provenance.locator, record_sha256=provenance.record_sha256,
                              record_id=clean_str(record.get("uuid"), 128)),
        details={key: value for key, value in details.items() if value not in (None, "")},
    )
