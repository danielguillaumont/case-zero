"""Hand a case to the platform your team already runs: MISP, TheHive or DFIR-IRIS.

Each file is written beside the report, from ``case.json`` alone, and nothing
is sent anywhere. Import them with the platform's own tools:

* ``misp.event.json``: a MISP event in MISP's JSON import format (Events >
  Import from > MISP JSON), with attributes typed the MISP way (``ip-src``,
  ``email-src``, ``email-dst``, ``url``, ``domain``, ``user-agent``, ``text``)
  and ``to_ids`` set only on values that are safe to block (no tenant
  addresses).
* ``thehive.alert.json``: a TheHive 5 alert body for ``POST /api/v1/alert``,
  with observables and the case's verdict as the description.
* ``iris.case.json``: the case, its IOCs and its timeline, shaped like the
  DFIR-IRIS API's request bodies. IRIS numbers IOC types and event
  categories per installation, so the file names them (``ioc_type``,
  ``event_category``) and the importer maps names to that instance's IDs.

The UUIDs are derived from the case fingerprint, so exporting the same case
twice gives the same event and attributes, and re-importing updates rather
than duplicates.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any

from casezero.exports import indicators

NAMESPACE = uuid.UUID("6f1b3c55-0f7e-4a3a-9d3c-9a3a5f0c2e11")
MISP_TYPES = {
    "ipv4-addr": ("ip-src", "Network activity", True),
    "ipv6-addr": ("ip-src", "Network activity", True),
    "url": ("url", "Network activity", True),
    "domain-name": ("domain", "Network activity", True),
    "user-agent": ("user-agent", "Network activity", False),
    "inbox-rule-name": ("text", "Persistence mechanism", False),
    "oauth-app-id": ("text", "Persistence mechanism", False),
}
HIVE_TYPES = {"ipv4-addr": "ip", "ipv6-addr": "ip", "url": "url", "domain-name": "domain", "email-addr": "mail",
              "user-agent": "user-agent"}
SEVERITY = {"confirmed": 3, "likely": 2, "possible": 1, "clear": 1}
WORST = ("confirmed", "likely", "possible", "clear")


def _uuid(case: dict[str, Any], *parts: str) -> str:
    return str(uuid.uuid5(NAMESPACE, ":".join((case["case_sha256"], *parts))))


def _worst(case: dict[str, Any]) -> str:
    verdicts = {a["verdict"] for a in case["accounts"]}
    return next((v for v in WORST if v in verdicts), "clear")


def _tenant(case: dict[str, Any]) -> set[str]:
    return {d.lower() for d in case.get("scope", {}).get("tenant_domains") or []}


def _email_kind(row: dict[str, Any], tenant: set[str]) -> tuple[str, bool]:
    """Forwarding targets are destinations; phishing senders are sources. Never block a tenant address."""
    internal = row["value"].rsplit("@", 1)[-1].lower() in tenant
    if "forwarding" in row["context"].lower():
        return "email-dst", not internal
    return "email-src", not internal


def _title(case: dict[str, Any]) -> str:
    return f"Business email compromise: {case['verdict_text']}"[:250]


def _accounts(case: dict[str, Any]) -> list[str]:
    return [a["user"] for a in case["accounts"] if a["verdict"] in ("confirmed", "likely") and a.get("user")]


def misp_event(case: dict[str, Any]) -> dict[str, Any]:
    tenant = _tenant(case)
    day = (case["scope"].get("last_event") or "1970-01-01")[:10]
    attributes = []
    for row in indicators(case):
        if row["type"] == "email-addr":
            kind, to_ids = _email_kind(row, tenant)
            category = "Payload delivery"
        elif row["type"] in MISP_TYPES:
            kind, category, to_ids = MISP_TYPES[row["type"]]
        else:
            continue
        comment = row["context"] + (f". Seen on {row['accounts']}." if row["accounts"] else ".")
        attributes.append({"uuid": _uuid(case, "attr", row["type"], row["value"]), "type": kind, "category": category,
                           "value": row["value"], "to_ids": to_ids, "comment": comment[:1000],
                           "first_seen": row["first_seen"] or None})
    return {"Event": {
        "uuid": _uuid(case, "event"),
        "info": _title(case),
        "date": day,
        "threat_level_id": "1" if _worst(case) == "confirmed" else "2",
        "analysis": "1",
        "distribution": "0",
        "published": False,
        "Tag": [{"name": "tlp:amber"}, {"name": "case-zero"}, {"name": 'misp-galaxy:mitre-attack-pattern="Phishing - T1566"'}],
        "Attribute": attributes,
    }}


def thehive_alert(case: dict[str, Any]) -> dict[str, Any]:
    observables = []
    for row in indicators(case):
        kind = HIVE_TYPES.get(row["type"], "other")
        observables.append({"dataType": kind, "data": row["value"], "message": row["context"][:1000],
                            "tags": [f"case-zero:{row['type']}"], "ioc": kind in ("ip", "url", "domain", "mail"), "tlp": 2})
    last = case["scope"].get("last_event")
    when = datetime.fromisoformat(last.replace("Z", "+00:00")) if last else datetime(1970, 1, 1, tzinfo=timezone.utc)
    accounts = _accounts(case)
    description = "\n".join([
        f"**{case['verdict_text']}**", "",
        "Accounts: " + (", ".join(accounts) if accounts else "none confirmed or likely"),
        f"Findings: {len(case['findings'])}. Case fingerprint: `{case['case_sha256']}`.",
        "Produced offline by Case Zero from the tenant's exported logs; open report.html for the full case.",
    ])
    return {
        "type": "business-email-compromise",
        "source": "case-zero",
        "sourceRef": case["case_sha256"][:20],
        "title": _title(case),
        "description": description,
        "severity": SEVERITY[_worst(case)],
        "date": int(when.timestamp() * 1000),
        "tags": ["case-zero", "bec"] + [f"account:{a}" for a in accounts[:20]],
        "tlp": 2,
        "pap": 2,
        "observables": observables,
    }


def iris_case(case: dict[str, Any]) -> dict[str, Any]:
    iocs = [{"ioc_value": row["value"], "ioc_type": MISP_TYPES.get(row["type"], ("email-src" if row["type"] == "email-addr"
                                                                                else "other",))[0],
             "ioc_description": row["context"][:1000], "ioc_tlp": "amber", "ioc_tags": "case-zero"}
            for row in indicators(case)]
    accounts = set(_accounts(case))
    timeline = []
    for finding in case["findings"]:
        if finding["user"] not in accounts or finding["severity"] == "low":
            continue
        timeline.append({"event_title": finding["title"][:200], "event_date": finding["timestamp"].replace("Z", ""),
                         "event_tz": "+00:00", "event_category": finding.get("phase", "").replace("_", " ").title(),
                         "event_content": finding["summary"][:2000], "event_source": "case-zero:" + finding["detection"],
                         "event_raw": json.dumps(finding["evidence"]), "event_in_summary": finding["severity"] == "high",
                         "event_assets": [finding["user"]] if finding["user"] else [], "event_iocs": finding["ips"]})
    return {
        "case": {"case_soc_id": case["case_sha256"][:16], "case_name": _title(case),
                 "case_description": f"{case['verdict_text']}\n\nAccounts: {', '.join(sorted(accounts)) or 'none'}.",
                 "classification": "compromised-account"},
        "iocs": iocs,
        "timeline": timeline,
        "note": "IRIS numbers IOC types and event categories per installation: map ioc_type and event_category to "
                "your instance's IDs when importing.",
    }


def write_all(case: dict[str, Any], out) -> list[str]:
    files = {
        "misp.event.json": misp_event(case),
        "thehive.alert.json": thehive_alert(case),
        "iris.case.json": iris_case(case),
    }
    for name, body in files.items():
        (out / name).write_text(json.dumps(body, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="")
    return list(files)
