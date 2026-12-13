"""Shared attacker infrastructure: what one case confirmed, the next case can use.

``case-zero intel export`` writes the attacker's infrastructure from confirmed
and likely cases: sign-in IPs, phishing hosts and URLs, phishing senders,
lookalike domains, phishing-kit user agents and OAuth app ids. It carries no
victim data: no account names, no subjects, no message content.

``triage --intel feed.csv`` (repeatable) then flags activity that matches:

* a sign-in from a known attacker IP, or app activity by a known attacker app
  (high, initial access);
* a visit to a known phishing host (high, initial access);
* a sign-in with a known phishing-kit user agent (medium);
* mail from a known phishing sender or lookalike domain (medium, per recipient).

Each finding names the feed and the case the value came from. Watch mode
builds a feed from every tenant's confirmed cases on each pass and applies it
to the others.
"""

from __future__ import annotations

import csv
import io
import ipaddress
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from casezero.detections import Context, Detection, Finding
from casezero.model import SIGNIN_SOURCES, Source

FIELDS = ["type", "value", "context", "first_seen", "case"]
TYPES = ("ip", "host", "url", "sender", "domain", "user_agent", "app_id")
MAX_ROWS = 200_000
AT_RISK = ("confirmed", "likely")

INTEL = Detection(
    "intel.known_infrastructure", "Activity from attacker infrastructure seen in another case", "initial_access",
    (), lambda ctx: [], "Sign-ins, app activity, phishing-page visits and mail that match an attacker indicator exported from an "
        "earlier confirmed case (case-zero intel export). High for sign-ins, app activity and visits, medium for mail.",
)


@dataclass
class Feed:
    entries: dict[str, dict[str, dict[str, Any]]] = field(default_factory=lambda: defaultdict(dict))
    files: list[str] = field(default_factory=list)

    def add(self, kind: str, value: str, context: str, first_seen: str, case: str, source: str) -> None:
        value = value.strip().lower() if kind != "url" else value.strip()
        if kind not in TYPES or not value:
            return
        if kind == "ip":
            try:
                value = str(ipaddress.ip_address(value))
            except ValueError:
                return
        entry = self.entries[kind].setdefault(value, {"context": context[:200], "first_seen": first_seen, "case": case,
                                                      "feed": source, "also": []})
        if case != entry["case"] and case not in entry["also"]:
            entry["also"].append(case)

    def get(self, kind: str, value: str | None) -> dict[str, Any] | None:
        if not value:
            return None
        return self.entries.get(kind, {}).get(value if kind == "url" else value.lower())

    def __len__(self) -> int:
        return sum(len(v) for v in self.entries.values())

    def without_case(self, case: str) -> "Feed":
        other = Feed(files=list(self.files))
        for kind, values in self.entries.items():
            for value, entry in values.items():
                if entry["case"] != case:
                    other.entries[kind][value] = entry
                elif entry["also"]:
                    others = [c for c in entry["also"] if c != case]
                    other.entries[kind][value] = {**entry, "case": others[0], "also": others[1:]}
        return other


def export_rows(case: dict[str, Any], label: str | None = None) -> list[dict[str, str]]:
    """The attacker infrastructure in one case, with no victim data."""
    label = label or str(case.get("case_sha256") or "")[:16]
    if not any(a["verdict"] in AT_RISK for a in case["accounts"]) and not (case.get("money") or {}).get("lookalikes"):
        return []
    rows: dict[tuple[str, str], dict[str, str]] = {}

    def add(kind: str, value: Any, context: str, when: str | None) -> None:
        if value:
            rows.setdefault((kind, str(value)), {"type": kind, "value": str(value), "context": context,
                                                 "first_seen": when or "", "case": label})

    at_risk = {a["user"] for a in case["accounts"] if a["verdict"] in AT_RISK}
    for ip in case.get("blast_radius", {}).get("indicators", {}).get("ips", []):
        info = case.get("ip_context", {}).get(ip) or {}
        org = ", ".join(str(x) for x in (info.get("org"), f"AS{info['asn']}" if info.get("asn") else None) if x)
        add("ip", ip, "Attacker sign-in or activity" + (f" ({org})" if org else ""), case["scope"].get("first_event"))
    for app_id in case.get("blast_radius", {}).get("indicators", {}).get("oauth_app_ids", []):
        add("app_id", app_id, "OAuth app used by the attacker", case["scope"].get("first_event"))
    for f in case["findings"]:
        if f["user"] in at_risk and f["detection"] == "signin.scripted_client" and f["severity"] == "high":
            add("user_agent", f["facts"].get("user_agent"), "Phishing-kit user agent", f["timestamp"])
    for c in case.get("clicks") or []:
        add("host", c.get("host"), "Phishing page host", c.get("visited"))
        add("url", c.get("url"), "Phishing page", c.get("visited"))
        if c.get("email") and not c["email"].get("known_sender"):
            add("sender", c["email"]["sender"], "Sender of a phishing email", c["email"].get("received"))
    for entry in (case.get("money") or {}).get("lookalikes", []):
        add("domain", entry["domain"], f"Lookalike of {entry['imitates']}", entry.get("first_seen"))
    return sorted(rows.values(), key=lambda r: (r["type"], r["value"]))


def to_csv(rows: list[dict[str, str]]) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=FIELDS, lineterminator="\n")
    writer.writeheader()
    for row in rows:
        writer.writerow({k: (("'" + v) if isinstance(v, str) and v[:1] in "=+-@" else v) for k, v in row.items()})
    return buffer.getvalue()


def load(paths: list[Path]) -> Feed:
    feed = Feed()
    for path in paths:
        text = path.read_text(encoding="utf-8-sig")
        reader = csv.DictReader(io.StringIO(text))
        if not reader.fieldnames or not {"type", "value"} <= set(reader.fieldnames):
            raise ValueError(f"{path.name}: an intel feed needs 'type' and 'value' columns")
        for n, row in enumerate(reader):
            if n >= MAX_ROWS:
                raise ValueError(f"{path.name}: more than {MAX_ROWS} rows")
            value = (row.get("value") or "").removeprefix("'")
            feed.add((row.get("type") or "").strip().lower(), value, row.get("context") or "",
                     row.get("first_seen") or "", row.get("case") or "", path.name)
        feed.files.append(path.name)
    return feed


def from_cases(cases: dict[str, dict[str, Any]]) -> Feed:
    """A feed built in memory from several cases, keyed by a label for each (watch uses the tenant name)."""
    feed = Feed()
    for label, case in cases.items():
        for row in export_rows(case, label):
            feed.add(row["type"], row["value"], row["context"], row["first_seen"], label, "portfolio")
    return feed


def _why(entry: dict[str, Any]) -> str:
    return f"{entry['context']}, from case {entry['case'] or '?'} in {entry['feed']}"


def match(ctx: Context, feed: Feed) -> list[Finding]:
    if not len(feed):
        return []
    groups: dict[tuple[str, str, str], list] = defaultdict(list)
    for event in ctx.events:
        if event.source in SIGNIN_SOURCES and event.operation == "SignIn" and event.success is not False:
            hit = feed.get("ip", event.ip)
            if hit:
                groups[(event.user or "", "ip", event.ip)].append((event, hit, "high"))
                continue
        if (event.source in SIGNIN_SOURCES and event.operation == "SignIn" and event.success is not False
                and event.user and (hit := feed.get("user_agent", event.user_agent))):
            groups[(event.user, "user_agent", (event.user_agent or "").lower())].append((event, hit, "medium"))
            continue
        app = str(event.details.get("app_id") or event.details.get("client_id") or "")
        if app and event.user and (hit := feed.get("app_id", app)):
            groups[(event.user, "app_id", app.lower())].append((event, hit, "high"))
            continue
        if event.source is Source.WEB and event.user:
            host = str(event.details.get("host") or "")
            if hit := feed.get("host", host):
                groups[(event.user, "host", host)].append((event, hit, "high"))
            continue
        if event.source is Source.MESSAGE_TRACE and event.user:
            sender = event.user
            domain = sender.rsplit("@", 1)[-1]
            hit = feed.get("sender", sender) or feed.get("domain", domain)
            if hit:
                for recipient in event.details.get("recipients", []):
                    address = str(recipient.get("address") or "").lower()
                    if address.rsplit("@", 1)[-1] in ctx.tenant_domains:
                        groups[(address, "mail", sender)].append((event, hit, "medium"))
    findings = []
    for (user, kind, value), hits in groups.items():
        first, entry, severity = hits[0]
        what = {"ip": f"Signed in from {value}", "app_id": f"Activity by app {value}",
                "host": f"Visited {value}", "mail": f"Received mail from {value}",
                "user_agent": f"Signed in with the client '{value}'"}[kind]
        findings.append(Finding(
            INTEL.id, INTEL.title, severity, "initial_access", user or None, first.timestamp,
            f"{what}, known attacker infrastructure ({_why(entry)}). {len(hits)} matching record(s).",
            [e.event_id for e, _, _ in hits][:50], [value] if kind == "ip" else [],
            {"kind": kind, "value": value, "context": entry["context"], "source_case": entry["case"],
             "feed": entry["feed"], "matches": len(hits)},
        ))
    return sorted(findings, key=lambda f: (f.timestamp, f.detection))
