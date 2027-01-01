"""What the evidence covers, and what it can't show.

A first responder's worst output is a false all-clear. This module measures
each log source's time span and gaps, checks for the fields that whole groups
of checks depend on, and lists the checks each gap disables. Triage uses it to
qualify a verdict when the attacker's activity runs up against the edge of the
evidence.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any

from casezero.model import PLATFORMS, SIGNIN_SOURCES, Event, Source, platforms_of

# Sign-ins and the audit log normally have activity every day. A small office
# can be silent over a weekend, so only a longer silence counts as a gap.
GAP = timedelta(hours=72)
EDGE = timedelta(hours=24)
DENSE_SOURCES = (Source.ENTRA_SIGNIN, Source.UNIFIED_AUDIT_LOG, Source.GOOGLE_LOGIN, Source.OKTA)
LABEL = {
    Source.UNIFIED_AUDIT_LOG: "Unified Audit Log",
    Source.ENTRA_SIGNIN: "Entra sign-in logs",
    Source.ENTRA_AUDIT: "Entra audit logs",
    Source.ENDPOINT: "Endpoint timeline",
    Source.WEB: "Browser history and web logs",
    Source.MESSAGE_TRACE: "Message trace",
    Source.MAILBOX_STATE: "Mailbox configuration",
    Source.GOOGLE_LOGIN: "Google Workspace login audit",
    Source.GOOGLE_AUDIT: "Google Workspace account and token audit",
    Source.OKTA: "Okta System Log",
    Source.GRAPH_ACTIVITY: "Microsoft Graph activity logs",
}


def _iso(moment: datetime | None) -> str | None:
    return moment.isoformat().replace("+00:00", "Z") if moment else None


def _parse(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def measure(events: list[Event], skipped: list[dict[str, Any]]) -> dict[str, Any]:
    by_source: dict[Source, list[datetime]] = defaultdict(list)
    for event in events:
        by_source[event.source].append(event.timestamp)
    sources = {}
    for source in Source:
        stamps = sorted(by_source.get(source, []))
        if not stamps:
            sources[source.value] = {"label": LABEL[source], "present": False, "records": 0, "first": None,
                                     "last": None, "days": 0, "gaps": []}
            continue
        gaps = []
        if source in DENSE_SOURCES:
            for before, after in zip(stamps, stamps[1:]):
                if after - before > GAP:
                    gaps.append({"from": _iso(before), "to": _iso(after),
                                 "hours": round((after - before).total_seconds() / 3600)})
        sources[source.value] = {
            "label": LABEL[source], "present": True, "records": len(stamps), "first": _iso(stamps[0]),
            "last": _iso(stamps[-1]), "days": round((stamps[-1] - stamps[0]).total_seconds() / 86400, 1), "gaps": gaps,
        }

    platforms = platforms_of({event.source for event in events})
    signins = [e for e in events if e.source in SIGNIN_SOURCES and e.operation == "SignIn"]
    ual = [e for e in events if e.source is Source.UNIFIED_AUDIT_LOG]
    fields = {
        "mail_items_accessed": sum(e.operation == "MailItemsAccessed" for e in ual),
        "send": sum(e.operation in ("Send", "SendAs", "SendOnBehalf") for e in ual),
        "signin_ip": sum(bool(e.ip) for e in signins),
        "signin_asn": sum(bool(e.details.get("asn")) for e in signins),
        "auth_protocol": sum(bool(e.details.get("auth_protocol")) for e in signins),
    }
    checks = []

    def check(name: str, ok: bool, good: str, bad: str, warn: bool = False) -> None:
        checks.append({"check": name, "status": "ok" if ok else ("warn" if warn else "missing"), "detail": good if ok else bad})

    core = [source for platform in platforms for source in PLATFORMS[platform]]
    for source in core:
        info = sources[source.value]
        disabled = [s["title"] for s in skipped if source.value in s["missing_sources"]]
        check(info["label"], info["present"],
              f"{info['records']:,} records, {_day(info['first'])} to {_day(info['last'])}"
              + (f", {len(info['gaps'])} gap(s) over {GAP.days} days" if info["gaps"] else ""),
              "Not provided. Checks that can't run: " + ("; ".join(disabled) if disabled else "none") + ".")
        if info["gaps"]:
            checks[-1]["status"] = "warn"
    if "google" in platforms:
        google = [e for e in events if e.source is Source.GOOGLE_AUDIT]
        check("OAuth grants (token audit)", any(e.details.get("google_app") == "token" for e in google),
              "Present, so third-party apps given mail access can be found.",
              "None. Add the Reports API token activity to see which apps users granted access to Gmail.", warn=True)
    if "microsoft365" not in platforms:
        return {"sources": sources, "fields": fields, "checks": checks, "platforms": platforms}
    check("Mailbox reads (MailItemsAccessed)", fields["mail_items_accessed"] > 0,
          f"{fields['mail_items_accessed']:,} records, so the report can say which messages were read.",
          "None. They need Audit Premium or Microsoft's expanded audit logging. Without them nobody can say which "
          "messages the attacker opened.", warn=True)
    check("Sent mail (Send)", fields["send"] > 0, f"{fields['send']:,} records.",
          "None. Mailbox send auditing may be off, so fraud email can't be traced from the audit log.", warn=True)
    trace = sources[Source.MESSAGE_TRACE.value]
    check("Message trace", trace["present"],
          f"{trace['records']:,} records, {_day(trace['first'])} to {_day(trace['last'])}, so recipients of the "
          "attacker's mail can be listed.",
          "Not provided. Add a Get-MessageTraceV2 or historical search export to list who received the attacker's "
          "mail.", warn=True)
    state = [e for e in events if e.source is Source.MAILBOX_STATE]
    rules = sum(e.details.get("kind") == "inbox_rule" for e in state)
    check("Mailbox configuration", bool(state),
          f"{rules:,} inbox rule(s) and {len(state) - rules:,} mailbox record(s), so footholds older than the logs "
          "can be found.",
          "Not provided. Add Get-InboxRule and Get-Mailbox exports (or run collect) to catch rules and forwarding "
          "created before the logs begin.", warn=True)
    if signins and any(e.source is Source.ENTRA_SIGNIN for e in signins):
        check("Sign-in network (ASN)", fields["signin_asn"] > 0,
              f"{fields['signin_asn']:,} of {len(signins):,} sign-ins carry an ASN.",
              "Sign-ins carry no ASN. Supply --ip-db or --ip-context to tell hosting from home networks.", warn=True)
        check("Sign-in protocol", fields["auth_protocol"] > 0,
              f"{fields['auth_protocol']:,} sign-ins carry authenticationProtocol.",
              "No authenticationProtocol field (export from the Graph beta endpoint), so device code phishing "
              "can only be seen from the app used.", warn=True)
    return {"sources": sources, "fields": fields, "checks": checks, "platforms": platforms}


def _day(text: str | None) -> str:
    return text[:10] if text else "?"


def window_notes(cov: dict[str, Any], accounts: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Notes for the limitations list when an attacker's activity meets the edge of a source or a gap."""
    notes = []
    for account in accounts:
        first, last = account.get("first_attacker_activity"), account.get("last_attacker_activity")
        if not first or account["verdict"] == "no_evidence":
            continue
        start, end = _parse(first), _parse(last or first)
        for key in (Source.ENTRA_SIGNIN.value, Source.UNIFIED_AUDIT_LOG.value, Source.GOOGLE_LOGIN.value, Source.OKTA.value):
            info = cov["sources"][key]
            if not info["present"]:
                continue
            if start - _parse(info["first"]) < EDGE:
                notes.append({"topic": f"Attack may predate the {info['label']}",
                              "detail": f"{account['user']}: attacker activity starts within a day of the first "
                                        f"{info['label']} record ({_day(info['first'])}). Export earlier logs to find "
                                        "the true first access."})
            for gap in info["gaps"]:
                if _parse(gap["from"]) - EDGE <= end and start <= _parse(gap["to"]) + EDGE:
                    notes.append({"topic": f"Gap in the {info['label']}",
                                  "detail": f"{account['user']}: no {info['label']} records from {gap['from']} to "
                                            f"{gap['to']} ({gap['hours']} h), next to the attacker's activity. Steps "
                                            "taken in that gap are invisible."})
    return notes
