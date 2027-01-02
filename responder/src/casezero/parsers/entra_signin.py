"""Entra ID sign-in logs.

Accepted shapes:

* Microsoft Graph ``signIn`` objects (v1.0 or beta), as written by
  Microsoft-Extractor-Suite, Get-MgAuditLogSignIn or the portal JSON download.
* The Entra portal CSV download (``Date (UTC)``, ``Request ID``, ...).

Interactive, non-interactive and service principal sign-ins all read here.
Token replay and stolen refresh tokens mostly show up as non-interactive
sign-ins, so a collection without them misses the attacker's later access.
A service principal sign-in has no user: the application is named instead.
"""

from __future__ import annotations

from typing import Any

from casezero.model import Event, Provenance, Source, clean_ip, clean_str, clean_user, parse_timestamp, token_key
from casezero.parsers._util import first

SOURCE = Source.ENTRA_SIGNIN


def matches(record: dict[str, Any]) -> bool:
    if "createdDateTime" in record and ("userPrincipalName" in record or "ipAddress" in record):
        return True
    return "Date (UTC)" in record and "Request ID" in record


def parse(record: dict[str, Any], provenance: Provenance) -> Event | str:
    if "createdDateTime" in record:
        return _parse_graph(record, provenance)
    return _parse_portal_csv(record, provenance)


def _signin_type(record: dict[str, Any]) -> str | None:
    types = record.get("signInEventTypes")
    if isinstance(types, list):
        named = [t for t in types if isinstance(t, str)]
        if named:
            return clean_str(named[0], 32)
    if record.get("servicePrincipalId") and not record.get("userPrincipalName"):
        return "servicePrincipal"
    interactive = record.get("isInteractive")
    if isinstance(interactive, bool):
        return "interactiveUser" if interactive else "nonInteractiveUser"
    return None


def _parse_graph(record: dict[str, Any], provenance: Provenance) -> Event | str:
    timestamp = parse_timestamp(record.get("createdDateTime"))
    if timestamp is None:
        return "no parseable createdDateTime"

    status = record.get("status") if isinstance(record.get("status"), dict) else {}
    error_code = status.get("errorCode")
    try:
        error_code = int(error_code) if error_code is not None else None
    except (TypeError, ValueError, OverflowError):
        error_code = None
    location = record.get("location") if isinstance(record.get("location"), dict) else {}
    device = record.get("deviceDetail") if isinstance(record.get("deviceDetail"), dict) else {}
    mfa = record.get("mfaDetail") if isinstance(record.get("mfaDetail"), dict) else {}

    details = {
        "error_code": error_code,
        "failure_reason": clean_str(status.get("failureReason")),
        "client_app": clean_str(record.get("clientAppUsed"), 128),
        "app_id": clean_str(record.get("appId"), 64),
        "resource": clean_str(record.get("resourceDisplayName"), 256),
        "resource_id": clean_str(record.get("resourceId"), 64),
        "interactive": record.get("isInteractive"),
        "auth_requirement": clean_str(record.get("authenticationRequirement"), 64),
        "conditional_access": clean_str(record.get("conditionalAccessStatus"), 64),
        "mfa_method": clean_str(mfa.get("authMethod"), 128),
        "risk_during_signin": clean_str(record.get("riskLevelDuringSignIn"), 32),
        "risk_state": clean_str(record.get("riskState"), 32),
        "city": clean_str(location.get("city"), 128),
        "asn": record.get("autonomousSystemNumber"),
        "device_os": clean_str(device.get("operatingSystem"), 128),
        "device_browser": clean_str(device.get("browser"), 128),
        "device_id": clean_str(device.get("deviceId"), 64),
        "device_compliant": device.get("isCompliant"),
        "correlation_id": clean_str(record.get("correlationId"), 64),
        # Older exports have no session ID; the token ID is then the only thread to follow.
        "session_id": clean_str(first(record, "sessionId", "uniqueTokenIdentifier"), 128),
        "token_id": token_key(record.get("uniqueTokenIdentifier")) if record.get("sessionId") else None,
        "user_object_id": clean_str(record.get("userId"), 64) if record.get("userPrincipalName") else None,
        "auth_protocol": clean_str(record.get("authenticationProtocol"), 64),
        "transfer_method": clean_str(record.get("originalTransferMethod"), 64),
        "signin_type": _signin_type(record) if "signInEventTypes" in record or "servicePrincipalId" in record else None,
        "service_principal": clean_str(record.get("servicePrincipalName"), 256),
        "service_principal_id": clean_str(record.get("servicePrincipalId"), 64),
    }
    service_principal = details["signin_type"] == "servicePrincipal"
    return Event(
        timestamp=timestamp,
        source=SOURCE,
        operation="SignIn",
        user=None if service_principal else clean_user(first(record, "userPrincipalName", "userId")),
        ip=clean_ip(record.get("ipAddress")),
        user_agent=clean_str(record.get("userAgent")),
        application=clean_str(record.get("appDisplayName"), 256),
        success=None if error_code is None else error_code == 0,
        country=clean_str(location.get("countryOrRegion"), 8),
        provenance=Provenance(
            file=provenance.file,
            locator=provenance.locator,
            record_sha256=provenance.record_sha256,
            record_id=clean_str(record.get("id"), 128),
        ),
        details={key: value for key, value in details.items() if value not in (None, "")},
    )


def _parse_portal_csv(record: dict[str, Any], provenance: Provenance) -> Event | str:
    timestamp = parse_timestamp(record.get("Date (UTC)"))
    if timestamp is None:
        return "no parseable Date (UTC)"

    status = clean_str(record.get("Status"), 32)
    error_code = clean_str(record.get("Sign-in error code"), 16)
    try:
        error_number = int(error_code) if error_code else None
    except ValueError:
        error_number = None
    if status:
        success = status.lower() == "success"
    elif error_number is not None:
        success = error_number == 0
    else:
        success = None

    # Portal "Location" is "City, State, CC"; the country code is last.
    location = clean_str(record.get("Location"), 256)
    country = location.rsplit(",", 1)[-1].strip() if location else None

    details = {
        "error_code": error_number,
        "failure_reason": clean_str(record.get("Failure reason")),
        "client_app": clean_str(record.get("Client app"), 128),
        "app_id": clean_str(record.get("Application ID"), 64),
        "resource": clean_str(record.get("Resource"), 256),
        "resource_id": clean_str(record.get("Resource ID"), 64),
        "auth_requirement": clean_str(record.get("Authentication requirement"), 64),
        "conditional_access": clean_str(record.get("Conditional Access"), 64),
        "mfa_method": clean_str(record.get("Multifactor authentication auth method"), 128),
        "location": location,
        "asn": clean_str(record.get("Autonomous system  number") or record.get("Autonomous system number"), 16),
        "device_os": clean_str(record.get("Operating System"), 128),
        "device_browser": clean_str(record.get("Browser"), 128),
        "device_id": clean_str(record.get("Device ID"), 64),
        "correlation_id": clean_str(record.get("Correlation ID"), 64),
        "session_id": clean_str(record.get("Session ID"), 128),
        "token_id": token_key(first(record, "Unique token identifier", "Unique Token Identifier")),
        "user_object_id": clean_str(record.get("User ID"), 64),
        "auth_protocol": clean_str(first(record, "Authentication Protocol", "Authentication protocol"), 64),
        "transfer_method": clean_str(first(record, "Original transfer method", "Original Transfer Method"), 64),
    }
    return Event(
        timestamp=timestamp,
        source=SOURCE,
        operation="SignIn",
        user=clean_user(first(record, "Username", "User principal name", "User ID")),
        ip=clean_ip(record.get("IP address")),
        user_agent=clean_str(record.get("User agent")),
        application=clean_str(record.get("Application"), 256),
        success=success,
        country=country or None,
        provenance=Provenance(
            file=provenance.file,
            locator=provenance.locator,
            record_sha256=provenance.record_sha256,
            record_id=clean_str(record.get("Request ID"), 128),
        ),
        details={key: value for key, value in details.items() if value not in (None, "")},
    )
