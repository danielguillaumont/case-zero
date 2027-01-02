"""Microsoft Graph activity logs: every Graph API call, with the token and session that made it.

Accepted shapes:

* A Log Analytics export of ``MicrosoftGraphActivityLogs`` (CSV or JSON), with ``TimeGenerated``, ``RequestUri`` and
  the other columns.
* Diagnostic-settings records from a storage account or event hub: ``category`` is ``MicrosoftGraphActivityLogs`` and
  the columns sit in ``properties``.

They name the user by object ID. Ingest swaps in the sign-in name when the sign-in logs carry both.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from casezero.model import Event, Provenance, Source, clean_ip, clean_str, clean_user, parse_timestamp, token_key

SOURCE = Source.GRAPH_ACTIVITY
_ID = re.compile(r"^(?:[0-9a-f]{8}-[0-9a-f-]{27,}|[A-Za-z0-9_\-=]{40,})$")
_AREAS = (
    ("mail rules", re.compile(r"/messagerules\b", re.I)),
    ("mail sent", re.compile(r"/(sendmail|send|reply|replyall|forward)$", re.I)),
    ("mail read", re.compile(r"/(messages|mailfolders|attachments|\$value)\b", re.I)),
    ("files", re.compile(r"/(drive|drives|sites|shares)\b", re.I)),
    ("directory", re.compile(r"^/(users|groups|directoryroles|rolemanagement|serviceprincipals|applications|organization|"
                             r"policies|identity|devices|directory)\b", re.I)),
)


def _row(record: dict[str, Any]) -> dict[str, Any]:
    """The columns by lower-cased name, from either shape."""
    inner = record.get("properties")
    merged = {**record, **inner} if isinstance(inner, dict) else record
    return {str(key).lower(): value for key, value in merged.items()}


def matches(record: dict[str, Any]) -> bool:
    if str(record.get("category") or "") == "MicrosoftGraphActivityLogs":
        return True
    return "RequestUri" in record and "RequestMethod" in record


def area(path: str) -> str:
    return next((name for name, pattern in _AREAS if pattern.search(path)), "other")


def _path(uri: str) -> str:
    """The API path without the version, the query or the long item IDs."""
    parts = [p for p in urlsplit(uri).path.split("/") if p]
    if parts and parts[0].lower() in ("v1.0", "beta"):
        parts = parts[1:]
    return "/" + "/".join("{id}" if _ID.match(p) else p for p in parts[:12])


def parse(record: dict[str, Any], provenance: Provenance) -> Event | str:
    row = _row(record)
    timestamp = parse_timestamp(row.get("timegenerated") or row.get("time"))
    if timestamp is None:
        return "Graph activity row without a readable time"
    uri = clean_str(row.get("requesturi"))
    if not uri:
        return "Graph activity row without a RequestUri"
    try:
        path = _path(uri)
    except ValueError:
        return "Graph activity row with a malformed RequestUri"
    try:
        status = int(row.get("responsestatuscode"))
    except (TypeError, ValueError, OverflowError):
        status = None
    mailbox = re.search(r"/users/([^/?]+)/", uri, re.I)
    method = (clean_str(row.get("requestmethod"), 16) or "?").upper()
    user = clean_user(row.get("userid"))
    details = {
        "method": method,
        "path": path,
        "area": area(path),
        # The mailbox a call names, when it isn't the caller's own: /users/{address}/messages.
        "mailbox": clean_user(mailbox[1]) if mailbox else None,
        "status": status,
        "app_id": clean_str(row.get("appid"), 64),
        "service_principal_id": clean_str(row.get("serviceprincipalid"), 64),
        "session_id": clean_str(row.get("sessionid"), 128),
        "token_id": token_key(row.get("signinactivityid")),
    }
    return Event(
        timestamp=timestamp,
        source=SOURCE,
        operation="GraphRequest",
        user=user,
        ip=clean_ip(row.get("ipaddress") or row.get("calleripaddress")),
        user_agent=clean_str(row.get("useragent")),
        application="Microsoft Graph",
        success=None if status is None else status < 400,
        country=None,
        provenance=Provenance(file=provenance.file, locator=provenance.locator, record_sha256=provenance.record_sha256,
                              record_id=clean_str(row.get("requestid"), 128)),
        details={key: value for key, value in details.items() if value not in (None, "")},
    )
