"""Web activity: browser history visits, web proxy logs and DNS query logs.

Accepted shapes:

* Visits from Chromium and Firefox history files, read by ``casezero.browser``.
* Proxy and DNS logs exported as CSV, JSON or NDJSON with a time column, a URL
  or domain column, and a user column (``user``, ``username``, ``cs-username``,
  ``upn``). A record with only a client IP is kept, but can't be tied to an
  account. Common column names from Squid, Zscaler, Umbrella, W3C and SIEM
  exports are recognized.

The client's address is internal, so it is kept in the details and never used
as the event's IP: the IP field stays reserved for where a sign-in came from.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from casezero.model import Event, Provenance, Source, clean_ip, clean_str, clean_user, parse_timestamp

SOURCE = Source.WEB

TIME = ("time", "timestamp", "datetime", "date_time", "@timestamp", "eventtime", "event_time", "date", "ts")
URL = ("url", "request_url", "requested_url", "cs-uri", "uri", "full_url")
HOST = ("host", "hostname", "domain", "cs-host", "dest_host", "destination", "query", "query_name", "qname",
        "dns_query", "querydomain")
USER = ("user", "username", "user_name", "cs-username", "upn", "login", "identity", "email")
CLIENT = ("client_ip", "src_ip", "c-ip", "source_ip", "client", "internal_ip", "clientip")
AGENT = ("user_agent", "useragent", "cs(user-agent)", "ua")
ID = ("id", "request_id", "event_id", "recordid", "record_id", "transaction_id")
DNS_HINTS = ("query", "query_name", "qname", "dns_query", "querydomain", "querytype", "query_type", "qtype")


def _lower(record: dict[str, Any]) -> dict[str, Any]:
    return {str(k).strip().lower(): v for k, v in record.items()}


def _first(record: dict[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        value = record.get(key)
        if value not in (None, ""):
            return value
    return None


def matches(record: dict[str, Any]) -> bool:
    if "BrowserHistory" in record and "url" in record and "visit_time" in record:
        return True
    low = _lower(record)
    return (any(k in low for k in TIME) and any(k in low for k in URL + HOST)
            and any(k in low for k in USER + CLIENT))


def _host(value: str | None) -> str | None:
    if not value:
        return None
    text = value.strip().rstrip(".").lower()
    if "://" not in text:
        text = "http://" + text
    try:
        host = urlsplit(text).hostname
    except ValueError:
        return None
    return host or None


def _user(value: Any) -> str | None:
    user = clean_user(value)
    if user and "\\" in user:
        user = user.rsplit("\\", 1)[1]
    return user or None


def parse(record: dict[str, Any], provenance: Provenance) -> Event | str:
    if "BrowserHistory" in record:
        when = parse_timestamp(record.get("visit_time"))
        url = clean_str(record.get("url"), 4096)
        if when is None or not url:
            return "browser visit without a time or URL"
        host = _host(url)
        details = {"kind": "browser", "url": url, "host": host, "title": clean_str(record.get("title"), 512),
                   "transition": clean_str(record.get("transition"), 32), "redirect": bool(record.get("redirect")),
                   "from_url": clean_str(record.get("from_url"), 4096), "from_host": _host(record.get("from_url"))}
        return Event(
            timestamp=when, source=SOURCE, operation="BrowserVisit", user=_user(record.get("profile_user")), ip=None,
            user_agent=None, application=clean_str(record.get("BrowserHistory"), 32), success=None, country=None,
            provenance=Provenance(file=provenance.file, locator=provenance.locator,
                                  record_sha256=provenance.record_sha256,
                                  record_id=clean_str(record.get("visit_id"), 64)),
            details={k: v for k, v in details.items() if v not in (None, "", False)},
        )
    low = _lower(record)
    when = parse_timestamp(_first(low, TIME))
    if when is None:
        return "web log record without a readable time"
    url = clean_str(_first(low, URL), 4096)
    host = _host(url) or _host(clean_str(_first(low, HOST), 512))
    if not host:
        return "web log record without a URL or domain"
    dns = not url and any(k in low for k in DNS_HINTS)
    details = {"kind": "dns" if dns else "proxy", "url": url, "host": host,
               "client_ip": clean_ip(_first(low, CLIENT)),
               "action": clean_str(_first(low, ("action", "disposition", "result", "status", "sc-status")), 64)}
    return Event(
        timestamp=when, source=SOURCE, operation="DnsQuery" if dns else "WebRequest", user=_user(_first(low, USER)),
        ip=None, user_agent=clean_str(_first(low, AGENT), 512), application=None, success=None, country=None,
        provenance=Provenance(file=provenance.file, locator=provenance.locator, record_sha256=provenance.record_sha256,
                              record_id=clean_str(_first(low, ID), 128)),
        details={k: v for k, v in details.items() if v not in (None, "")},
    )
