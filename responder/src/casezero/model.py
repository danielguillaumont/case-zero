"""Normalized event model shared by every parser.

Every event keeps a pointer back to the exact source record it came from, so
any later finding can cite file, line and a content hash instead of a summary.
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any


class Source(StrEnum):
    UNIFIED_AUDIT_LOG = "ual"
    ENTRA_SIGNIN = "entra_signin"
    ENTRA_AUDIT = "entra_audit"
    ENDPOINT = "endpoint"  # Hayabusa timelines from Windows event logs
    MESSAGE_TRACE = "message_trace"  # Exchange Online message trace exports
    MAILBOX_STATE = "mailbox_state"  # inbox rules and forwarding in place at collection time
    GOOGLE_LOGIN = "google_login"  # Google Workspace login audit (Reports API application "login")
    GOOGLE_AUDIT = "google_audit"  # Google Workspace user_accounts, token and admin audit
    OKTA = "okta"  # Okta System Log, when Okta is the identity provider
    GRAPH_ACTIVITY = "graph_activity"  # Microsoft Graph activity logs: every API call an app or token made
    WEB = "web"  # browser history, web proxy and DNS logs from the user's side


# Every source that records sign-ins. Sign-in checks and the baseline treat them alike.
SIGNIN_SOURCES = frozenset({Source.ENTRA_SIGNIN, Source.GOOGLE_LOGIN, Source.OKTA})

# The core logs of each platform. A case is missing a core log only for a platform it has evidence from.
PLATFORMS: dict[str, tuple[Source, ...]] = {
    "microsoft365": (Source.UNIFIED_AUDIT_LOG, Source.ENTRA_SIGNIN, Source.ENTRA_AUDIT),
    "google": (Source.GOOGLE_LOGIN, Source.GOOGLE_AUDIT),
    "okta": (Source.OKTA,),
}


def platforms_of(sources: set[Source]) -> list[str]:
    """The platforms the evidence comes from. Microsoft 365 when nothing says otherwise.

    Message trace and mailbox configuration are Microsoft 365 exports, so they bring Microsoft 365 in even when
    its core logs are absent (an Okta or Google export alongside them).
    """
    found = [name for name, core in PLATFORMS.items() if sources & set(core)]
    if "microsoft365" not in found and sources & {Source.MESSAGE_TRACE, Source.MAILBOX_STATE, Source.GRAPH_ACTIVITY}:
        found.insert(0, "microsoft365")
    return found or ["microsoft365"]


# Optional logs that only exist on one platform. The endpoint timeline belongs to none.
PLATFORM_EXTRAS = {Source.MESSAGE_TRACE: "microsoft365", Source.MAILBOX_STATE: "microsoft365",
                   Source.GRAPH_ACTIVITY: "microsoft365"}


def platform_of(source: Source) -> str | None:
    return next((name for name, core in PLATFORMS.items() if source in core), PLATFORM_EXTRAS.get(source))


@dataclass(frozen=True, slots=True)
class Provenance:
    """Where a normalized event came from, precisely enough to re-find it."""

    file: str  # path relative to the evidence folder, forward slashes
    locator: str  # "line:12" for NDJSON/CSV, "index:3" for JSON arrays
    record_sha256: str  # hash of the canonical raw record
    record_id: str | None = None  # the record's own ID when the log has one


SHARED_DETAILS = ("workload", "client_info", "mailbox_owner", "result_status", "mail_access", "app_id", "device_os",
                  "device_browser", "device_id", "asn_org", "status", "direction", "sender", "recipient")


@dataclass(frozen=True, slots=True)
class Event:
    timestamp: datetime  # always UTC
    source: Source
    operation: str
    user: str | None  # lower-cased UPN or object ID
    ip: str | None
    user_agent: str | None
    application: str | None
    success: bool | None
    country: str | None
    provenance: Provenance
    details: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        # A month of tenant logs repeats the same few users, addresses, agents
        # and apps millions of times: share one copy of each string.
        for name in ("operation", "user", "ip", "user_agent", "application", "country"):
            value = getattr(self, name)
            if value is not None:
                object.__setattr__(self, name, sys.intern(value))
        for key in SHARED_DETAILS:
            value = self.details.get(key)
            if type(value) is str and len(value) <= 512:
                self.details[key] = sys.intern(value)

    @property
    def event_id(self) -> str:
        """Stable ID derived from source and record hash."""
        return f"{self.source.value}:{self.provenance.record_sha256[:16]}"

    def to_json(self) -> dict[str, Any]:
        data = asdict(self)
        data["timestamp"] = self.timestamp.isoformat().replace("+00:00", "Z")
        data["source"] = self.source.value
        data["event_id"] = self.event_id
        return data


_CANONICAL = json.JSONEncoder(sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode


def canonical_hash(record: Any) -> str:
    """SHA-256 of a record serialized with sorted keys and no whitespace."""
    payload = _CANONICAL(record)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def parse_timestamp(value: Any) -> datetime | None:
    """Parse the timestamp shapes Microsoft exports use into aware UTC datetimes.

    Naive timestamps are treated as UTC, which is what UAL CreationTime and
    Graph *DateTime fields are documented to be.
    """
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    # Graph emits 7 fractional digits; fromisoformat accepts at most 6.
    if "." in text:
        head, _, tail = text.partition(".")
        digits = ""
        rest = ""
        for index, char in enumerate(tail):
            if char.isdigit():
                digits += char
            else:
                rest = tail[index:]
                break
        text = f"{head}.{digits[:6]}{rest}" if digits else f"{head}{rest}"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        for fmt in ("%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y %H:%M:%S", "%m/%d/%Y %H:%M"):
            try:
                parsed = datetime.strptime(value.strip(), fmt)
                break
            except ValueError:
                continue
        else:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def token_key(value: Any) -> str | None:
    """One spelling for a token ID, so the same token matches across logs.

    Exchange, SharePoint, Teams and Graph activity logs carry the ID as base64url of 16 bytes. Sign-in exports carry
    that, or the same value as a GUID, or base64 of the GUID's text, depending on the export.
    """
    text = clean_str(value, 128)
    if text is None:
        return None
    bare = text.rstrip("=")
    if len(bare) == 48:  # base64 of a 36-character GUID
        try:
            decoded = base64.b64decode(bare + "=" * (-len(bare) % 4), altchars=b"-_").decode("ascii")
            text = str(uuid.UUID(decoded))
        except (ValueError, UnicodeDecodeError):
            return bare
    if len(text) == 36:
        try:
            return base64.urlsafe_b64encode(uuid.UUID(text).bytes_le).decode("ascii").rstrip("=")
        except ValueError:
            return text
    return bare


def clean_str(value: Any, limit: int = 2048) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    return text[:limit]


def clean_user(value: Any) -> str | None:
    text = clean_str(value, 320)
    return text.lower() if text else None


def clean_ip(value: Any) -> str | None:
    """Strip ports and brackets that UAL ClientIP values often carry."""
    text = clean_str(value, 64)
    if not text:
        return None
    if text.startswith("["):  # [2001:db8::1]:443
        return text[1:].split("]", 1)[0] or None
    if text.count(":") == 1:  # 203.0.113.5:443
        return text.split(":", 1)[0] or None
    return text
