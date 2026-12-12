"""What changed between two triages of the same tenant.

During a live incident the logs are pulled again every few hours, and the
question is "what's new since this morning?". ``compare(old, new)`` matches
the two cases on stable keys (account, detection and first-event time for
findings, record content for evidence) and reports what appeared, what went
away and what changed, in a form a ticket update can quote directly.
"""

from __future__ import annotations

from typing import Any

from casezero.triage import VERDICTS

SERIOUS = ("high", "medium")


def _rank(verdict: str) -> int:
    return len(VERDICTS) - VERDICTS.index(verdict) if verdict in VERDICTS else 0


def _at_risk(case: dict[str, Any]) -> dict[str, str]:
    return {a["user"]: a["verdict"] for a in case["accounts"] if a["user"] and a["verdict"] != "no_evidence"}


def _finding_key(f: dict[str, Any]) -> tuple[str, str, str]:
    return (f["detection"], f["user"] or "", f["timestamp"] or "")


def _footholds(case: dict[str, Any]) -> dict[tuple[str, str, str], dict[str, Any]]:
    items = {}
    for account in case["accounts"]:
        for item in account["answers"]["persistence"].get("items", []):
            facts = item.get("facts") or {}
            what = facts.get("rule_name") or facts.get("forward_to") or facts.get("app") or facts.get("method") or item["detection"]
            items[(account["user"] or "", item["detection"], str(what))] = item
    return items


def _indicators(case: dict[str, Any]) -> set[str]:
    found = set(case.get("blast_radius", {}).get("indicators", {}).get("ips", []))
    for f in case["findings"]:
        if f["severity"] in SERIOUS:
            found.update(f["ips"])
            found.update(a for a in (f["facts"].get("forward_targets") or [f["facts"].get("forward_to")]) if a)
    return found


def _people(case: dict[str, Any]) -> set[str]:
    return {p["address"] for p in case.get("notify", {}).get("people", []) if p.get("address")}


def compare(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    before, after = _at_risk(old), _at_risk(new)
    accounts = {
        "new": [{"user": u, "verdict": v} for u, v in sorted(after.items()) if u not in before],
        "cleared": [{"user": u, "verdict": v} for u, v in sorted(before.items()) if u not in after],
        "changed": [{"user": u, "from": before[u], "to": v} for u, v in sorted(after.items())
                    if u in before and before[u] != v],
    }
    old_findings = {_finding_key(f): f for f in old["findings"] if f["severity"] in SERIOUS}
    new_findings = {_finding_key(f): f for f in new["findings"] if f["severity"] in SERIOUS}

    def brief(f: dict[str, Any]) -> dict[str, Any]:
        return {"detection": f["detection"], "title": f["title"], "severity": f["severity"], "user": f["user"],
                "timestamp": f["timestamp"], "summary": f["summary"]}

    findings = {
        "new": [brief(f) for k, f in sorted(new_findings.items()) if k not in old_findings],
        "gone": [brief(f) for k, f in sorted(old_findings.items()) if k not in new_findings],
    }
    old_holds, new_holds = _footholds(old), _footholds(new)
    footholds = {
        "new": [{"user": k[0], "detection": k[1], "what": k[2]} for k in sorted(new_holds) if k not in old_holds],
        "removed": [{"user": k[0], "detection": k[1], "what": k[2]} for k in sorted(old_holds) if k not in new_holds],
    }
    old_ind, new_ind = _indicators(old), _indicators(new)
    old_people, new_people = _people(old), _people(new)
    verdict = {"from": old["verdict"], "to": new["verdict"]}
    worse = (_rank(new["verdict"]) > _rank(old["verdict"]) or bool(accounts["new"]) or bool(findings["new"])
             or any(_rank(c["to"]) > _rank(c["from"]) for c in accounts["changed"]))
    result = {
        "previous": {"case_sha256": old.get("case_sha256"), "last_event": old["scope"]["last_event"],
                     "events": old["scope"]["events"]},
        "current": {"case_sha256": new.get("case_sha256"), "last_event": new["scope"]["last_event"],
                    "events": new["scope"]["events"]},
        "verdict": verdict,
        "accounts": accounts,
        "findings": findings,
        "footholds": footholds,
        "indicators": {"new": sorted(new_ind - old_ind), "gone": sorted(old_ind - new_ind)},
        "people_to_warn": {"new": sorted(new_people - old_people)},
        "worse": worse,
    }
    result["unchanged"] = not any((
        verdict["from"] != verdict["to"], *accounts.values(), *findings.values(), *footholds.values(),
        result["indicators"]["new"], result["indicators"]["gone"], result["people_to_warn"]["new"]))
    return result


def headline(d: dict[str, Any]) -> str:
    if d["unchanged"]:
        return "No change since the previous run."
    parts = []
    if d["verdict"]["from"] != d["verdict"]["to"]:
        parts.append(f"verdict {d['verdict']['from']} -> {d['verdict']['to']}")
    for key, label in (("new", "new account(s) at risk"), ("cleared", "account(s) cleared"), ("changed", "verdict change(s)")):
        if d["accounts"][key]:
            parts.append(f"{len(d['accounts'][key])} {label}")
    if d["findings"]["new"]:
        parts.append(f"{len(d['findings']['new'])} new finding(s)")
    if d["footholds"]["new"]:
        parts.append(f"{len(d['footholds']['new'])} new foothold(s)")
    if d["footholds"]["removed"]:
        parts.append(f"{len(d['footholds']['removed'])} foothold(s) removed")
    if d["indicators"]["new"]:
        parts.append(f"{len(d['indicators']['new'])} new indicator(s)")
    if d["people_to_warn"]["new"]:
        parts.append(f"{len(d['people_to_warn']['new'])} more people to warn")
    return "Since the previous run: " + ", ".join(parts) + "."


def markdown(d: dict[str, Any]) -> str:
    lines = [f"# {headline(d)}", "",
             f"Previous run: logs to {d['previous']['last_event']} ({d['previous']['events']:,} events). "
             f"This run: logs to {d['current']['last_event']} ({d['current']['events']:,} events).", ""]

    def section(title: str, items: list[str]) -> None:
        if items:
            lines.extend([f"## {title}", "", *[f"- {i}" for i in items], ""])

    section("Accounts newly at risk", [f"{a['user']}: {a['verdict']}" for a in d["accounts"]["new"]])
    section("Verdict changes", [f"{a['user']}: {a['from']} -> {a['to']}" for a in d["accounts"]["changed"]])
    section("Accounts cleared", [f"{a['user']} (was {a['verdict']})" for a in d["accounts"]["cleared"]])
    section("New findings", [f"{f['timestamp']} {f['user']}: [{f['severity']}] {f['title']}. {f['summary']}" for f in d["findings"]["new"]])
    section("New footholds", [f"{h['user']}: {h['detection']} ({h['what']})" for h in d["footholds"]["new"]])
    section("Footholds no longer seen", [f"{h['user']}: {h['detection']} ({h['what']})" for h in d["footholds"]["removed"]])
    section("New indicators", d["indicators"]["new"])
    section("New people to warn", d["people_to_warn"]["new"])
    return "\n".join(lines).rstrip() + "\n"
