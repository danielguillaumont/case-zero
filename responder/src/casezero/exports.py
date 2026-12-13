"""Hand the case to other tools: a Timesketch timeline, an indicator list and a STIX 2.1 bundle.

Every export is derived from case.json alone and is deterministic: the same
case always produces the same bytes, with no wall-clock timestamps or random
IDs, so exports can be hashed and compared like the case itself.
"""

from __future__ import annotations

import csv
import io
import json
import uuid
from collections import defaultdict
from typing import Any

from casezero.detections import FORWARDING, OAUTH_GRANTS
from casezero.safe_text import terminal

# A fixed namespace so STIX IDs are stable for the same indicator value.
STIX_NAMESPACE = uuid.UUID("6f1c3b5e-2a7d-4c1e-9b0a-c45e2e0c0de0")
TIMELINE_FIELDS = ["message", "datetime", "timestamp_desc", "source", "operation", "user", "ip", "user_agent",
                   "findings", "severity", "event_id", "record_file", "record_locator", "record_sha256"]
INDICATOR_FIELDS = ["type", "value", "context", "first_seen", "accounts"]
SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}


def _csv(rows: list[dict[str, Any]], fields: list[str]) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=fields, lineterminator="\n")
    writer.writeheader()
    for row in rows:
        writer.writerow({k: _cell(row.get(k)) for k in fields})
    return buffer.getvalue()


def _cell(value: Any) -> Any:
    # Spreadsheet formula injection: log content is attacker-controlled. Invisible and direction-changing
    # characters are shown as markers so a spreadsheet can't display one name as another.
    if isinstance(value, str):
        return ("'" if value[:1] in ("=", "+", "-", "@", "\t", "\r") else "") + terminal(value)
    return value if value is not None else ""


def timeline_csv(case: dict[str, Any]) -> str:
    """Every record the case cites, in Timesketch's CSV import format."""
    cited_by: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for finding in case["findings"]:
        for event_id in finding["evidence"]:
            cited_by[event_id].append(finding)
    rows = []
    for event_id, event in sorted(case["evidence"].items(), key=lambda item: (item[1]["timestamp"], item[0])):
        findings = cited_by.get(event_id, [])
        worst = max((f["severity"] for f in findings), key=lambda s: SEVERITY_RANK[s], default="")
        titles = sorted({f["title"] for f in findings})
        who = event.get("user") or "unknown account"
        message = f"{event['operation']} by {who}" + (f" from {event['ip']}" if event.get("ip") else "")
        if titles:
            message += f" [{'; '.join(titles)}]"
        prov = event["provenance"]
        rows.append({
            "message": message,
            "datetime": event["timestamp"],
            "timestamp_desc": f"{event['source']} event time",
            "source": event["source"],
            "operation": event["operation"],
            "user": event.get("user"),
            "ip": event.get("ip"),
            "user_agent": event.get("user_agent"),
            "findings": ", ".join(sorted({f["detection"] for f in findings})),
            "severity": worst,
            "event_id": event_id,
            "record_file": prov["file"],
            "record_locator": prov["locator"],
            "record_sha256": prov["record_sha256"],
        })
    return _csv(rows, TIMELINE_FIELDS)


def indicators(case: dict[str, Any]) -> list[dict[str, Any]]:
    """Indicators from serious findings on affected accounts, plus the blast-radius pivots."""
    affected = {a["user"] for a in case["accounts"] if a["verdict"] in ("confirmed", "likely")}
    found: dict[tuple[str, str], dict[str, Any]] = {}

    def add(kind: str, value: Any, context: str, when: str, user: str | None) -> None:
        if not value:
            return
        key = (kind, str(value))
        entry = found.setdefault(key, {"type": kind, "value": str(value), "context": context, "first_seen": when,
                                       "accounts": set()})
        entry["first_seen"] = min(entry["first_seen"], when)
        if user:
            entry["accounts"].add(user)

    for f in case["findings"]:
        if f["user"] not in affected or SEVERITY_RANK[f["severity"]] < SEVERITY_RANK["medium"]:
            continue
        facts = f["facts"]
        for ip in f["ips"]:
            info = case["ip_context"].get(ip) or {}
            org = ", ".join(str(x) for x in (info.get("org"), f"AS{info['asn']}" if info.get("asn") else None,
                                             info.get("country")) if x)
            add("ipv4-addr" if ":" not in ip else "ipv6-addr", ip, f"Attacker infrastructure{f' ({org})' if org else ''}",
                f["timestamp"], f["user"])
        if f["detection"] == "signin.scripted_client":
            add("user-agent", facts.get("user_agent"), "User agent of the phishing kit", f["timestamp"], f["user"])
        if f["detection"] in FORWARDING + ("mailbox.rule_in_place",):
            for address in facts.get("forward_targets") or [facts.get("forward_to")]:
                if address:
                    add("email-addr", address, "External forwarding destination", f["timestamp"], f["user"])
        if f["detection"] in ("mailbox.suspicious_inbox_rule", "mailbox.rule_in_place"):
            add("inbox-rule-name", facts.get("rule_name"), "Name of the attacker's inbox rule", f["timestamp"], f["user"])
        if f["detection"] in OAUTH_GRANTS:
            add("oauth-app-id", facts.get("app_id"), f"OAuth app '{facts.get('app')}' granted {', '.join(facts.get('scopes', []))}",
                f["timestamp"], f["user"])
    for c in case.get("clicks") or []:
        add("url", c.get("url"), "Phishing page the victim visited", c["visited"], c["user"])
        add("domain-name", c.get("host"), "Host of the phishing page", c["visited"], c["user"])
        if c.get("email") and not c["email"].get("known_sender"):
            add("email-addr", c["email"]["sender"], f"Sender of the phishing email '{c['email']['subject']}'",
                c["email"]["received"], c["user"])
    for app_id in case.get("blast_radius", {}).get("indicators", {}).get("oauth_app_ids", []):
        add("oauth-app-id", app_id, "OAuth app used by the attacker", case["scope"]["first_event"] or "", None)
    rows = []
    for entry in sorted(found.values(), key=lambda e: (e["first_seen"], e["type"], e["value"])):
        rows.append({**entry, "accounts": ", ".join(sorted(entry["accounts"]))})
    return rows


def indicators_csv(case: dict[str, Any]) -> str:
    return _csv(indicators(case), INDICATOR_FIELDS)


def stix_bundle(case: dict[str, Any]) -> dict[str, Any]:
    """STIX 2.1 indicators for the values that STIX patterns cover: IPs, email addresses, URLs and domains."""
    created = case["scope"]["last_event"] or case["scope"]["first_event"] or "1970-01-01T00:00:00Z"
    created = created if "." in created else created.replace("Z", ".000Z")
    patterns = {"ipv4-addr": "ipv4-addr:value", "ipv6-addr": "ipv6-addr:value", "email-addr": "email-addr:value",
                "url": "url:value", "domain-name": "domain-name:value"}
    objects: list[dict[str, Any]] = []
    for row in indicators(case):
        path = patterns.get(row["type"])
        if not path:
            continue
        value = row["value"].replace("\\", "\\\\").replace("'", "\\'")
        valid_from = row["first_seen"] if "." in row["first_seen"] else row["first_seen"].replace("Z", ".000Z")
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": f"indicator--{uuid.uuid5(STIX_NAMESPACE, row['type'] + ':' + row['value'])}",
            "created": created,
            "modified": created,
            "name": f"{row['type']} {row['value']}",
            "description": row["context"] + (f". Seen on {row['accounts']}." if row["accounts"] else "."),
            "indicator_types": ["malicious-activity"],
            "pattern": f"[{path} = '{value}']",
            "pattern_type": "stix",
            "valid_from": valid_from,
            "labels": ["business-email-compromise"],
        })
    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid5(STIX_NAMESPACE, case['case_sha256'])}",
        "objects": objects,
    }


def write_all(case: dict[str, Any], out) -> list[str]:
    files = {
        "timeline.csv": timeline_csv(case),
        "indicators.csv": indicators_csv(case),
        "indicators.stix.json": json.dumps(stix_bundle(case), indent=2) + "\n",
    }
    from casezero.exposure import exposure_csv

    files["exposure.csv"] = exposure_csv(case)
    files["notify.csv"] = notify_csv(case)
    files["counterparties.csv"] = counterparties_csv(case)
    from casezero.hunt import markdown as hunting

    files["hunting.md"] = hunting(case)
    from casezero.attack import layer_json

    files["attack-layer.json"] = layer_json(case)
    for name, text in files.items():
        (out / name).write_text(text, encoding="utf-8", newline="")
    from casezero.handoff import write_all as handoff

    return list(files) + handoff(case, out)


NOTIFY_FIELDS = ["address", "who", "messages", "first", "subjects", "senders", "delivery"]


def notify_csv(case: dict[str, Any]) -> str:
    rows = []
    for person in (case.get("notify") or {}).get("people", []):
        who = ("compromised, " if person["compromised"] else "") + ("internal" if person["internal"] else "external")
        rows.append({"address": person["address"], "who": who, "messages": person["messages"], "first": person["first"],
                     "subjects": "; ".join(person["subjects"]), "senders": "; ".join(person["senders"]),
                     "delivery": "; ".join(person["statuses"])})
    return _csv(rows, NOTIFY_FIELDS)


COUNTERPARTY_FIELDS = ["party", "why", "first_contact", "last_contact", "subjects", "what_to_do"]


def counterparties_csv(case: dict[str, Any]) -> str:
    """Who to call about payments, one row per party, for whoever works the phones."""
    rows = [{"party": r["party"], "why": "; ".join(r["roles"]), "first_contact": r["first"], "last_contact": r["last"],
             "subjects": "; ".join(r["subjects"]), "what_to_do": r["action"]}
            for r in (case.get("money") or {}).get("counterparties", [])]
    return _csv(rows, COUNTERPARTY_FIELDS)

