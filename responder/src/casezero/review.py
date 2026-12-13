"""The post-incident review: an executive timeline, the root cause, and NIST CSF 2.0 Respond and Recover
outcomes, filled from the case, the journal and the cleanup check.

Aligned with NIST SP 800-61 Rev. 3 (Incident Response Recommendations and Considerations for Cybersecurity Risk
Management, April 2025), which organizes incident response around the CSF 2.0 functions. Every line that states a
fact cites the records or journal entries behind it. What the evidence can't show is left as a question.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from casezero.attack import techniques
from casezero.report import defang


def _short(value: str | None) -> str:
    return (value or "")[:16].replace("T", " ")


def timeline(case: dict[str, Any], journal: list[dict[str, Any]], aware: datetime | None = None,
             verify: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """From the first sign of the attack to the cleanup check, one line per milestone."""
    accounts = [a for a in case.get("accounts", []) if a.get("verdict") in ("confirmed", "likely") and a.get("user")]
    findings = sorted(case.get("findings", []), key=lambda f: f["timestamp"])
    serious = [f for f in findings if f["severity"] in ("high", "medium")
               and any(f.get("user") == a["user"] for a in accounts)]
    rows: list[dict[str, Any]] = []

    def add(at: str | None, phase: str, what: str, source: list[str]) -> None:
        if at:
            rows.append({"at": at, "phase": phase, "what": what, "evidence": source[:6]})

    for click in case.get("clicks", [])[:1]:
        add(click.get("visited"), "Lure", f"{click.get('user')} visits the phishing page {defang(click.get('host') or '')}",
            click.get("evidence", []))
    firsts = sorted((a for a in accounts if a.get("first_attacker_activity")), key=lambda a: a["first_attacker_activity"])
    if firsts:
        a = firsts[0]
        cited = a["answers"]["first_access"].get("evidence", [])
        add(a["first_attacker_activity"], "Initial access", f"Attacker first signs in as {a['user']}",
            [e for e in cited if not e.startswith("web:")] or cited)
    seen: set[str] = set()
    for f in serious:
        if f["phase"] in ("initial_access",) or f["detection"] in seen:
            continue
        seen.add(f["detection"])
        add(f["timestamp"], f["phase"].replace("_", " ").capitalize(), f"{f['title']} ({f['user']})", f["evidence"])
    lasts = sorted((a for a in accounts if a.get("last_attacker_activity")), key=lambda a: a["last_attacker_activity"])
    if lasts:
        add(lasts[-1]["last_attacker_activity"], "Last activity", f"Last attacker activity in the logs ({lasts[-1]['user']})",
            lasts[-1]["answers"]["still_active"].get("evidence", []))
    if aware:
        add(aware.strftime("%Y-%m-%dT%H:%M:%SZ"), "Detection", "The organization became aware", [])
    for entry in journal:
        if entry.get("kind") in ("action", "decision", "handoff"):
            add(entry.get("at"), "Response", f"{entry['text']} ({entry.get('by', '?')})", [f"journal:{entry.get('seq', '?')}"])
    if verify:
        add(verify.get("checked_at") or verify.get("window", {}).get("end"), "Recovery",
            f"Cleanup check: {verify.get('status', 'unknown')}", [])
    return sorted(rows, key=lambda r: r["at"])


def csf_outcomes(case: dict[str, Any], journal: list[dict[str, Any]], verify: dict[str, Any] | None,
                 custody: bool, clocks: dict[str, Any] | None) -> list[dict[str, Any]]:
    """CSF 2.0 Respond (RS) and Recover (RC) outcomes, each marked from what the records show."""
    actions = [e for e in journal if e.get("kind") == "action"]
    notified = [e for e in journal if e.get("kind") in ("action", "handoff") and
                any(word in e.get("text", "").lower() for word in ("notif", "told", "warned", "report", "letter", "informed"))]
    accounts = [a for a in case.get("accounts", []) if a.get("verdict") in ("confirmed", "likely")]
    active = [a for a in accounts if str(a["answers"].get("still_active", {}).get("answer", "")).startswith("Assume yes")]
    vstatus = (verify or {}).get("status")

    def row(code: str, outcome: str, status: str, shows: str) -> dict[str, Any]:
        return {"id": code, "outcome": outcome, "status": status, "shows": shows}

    return [
        row("RS.MA-02", "Incident reports are triaged and validated", "met",
            f"Triaged by Case Zero {case.get('tool', {}).get('version', '')}: {case.get('verdict_text', '')}."),
        row("RS.MA-03", "Incidents are categorized and prioritized", "met" if accounts else "open",
            f"{len(accounts)} account(s) confirmed or likely compromised, findings ranked by severity." if accounts
            else "No compromised account: decide whether this is an incident."),
        row("RS.AN-03", "Analysis is performed to establish what has taken place and the root cause",
            "met" if (case.get("posture") or {}).get("root_cause") else "partial",
            (case.get("posture") or {}).get("root_cause") or "What happened is established; the root cause needs a person."),
        row("RS.AN-06", "Actions performed during an investigation are recorded, and the records' integrity and "
            "provenance are preserved", "met" if journal else "open",
            f"{len(journal)} hash-chained journal entr{'y' if len(journal) == 1 else 'ies'}." if journal else "No journal yet: case-zero journal add."),
        row("RS.AN-07", "Incident data and metadata are collected, and their integrity and provenance are preserved",
            "met" if custody else "partial",
            ("Every evidence file hashed in scope; signed custody bundle present." if custody else
             f"Every evidence file hashed in scope (case {str(case.get('case_sha256', ''))[:12]}); no custody bundle yet: "
             "case-zero bundle.")),
        row("RS.AN-08", "An incident's magnitude is estimated and validated", "met" if case.get("blast_radius") else "partial",
            f"Every other account searched for the attacker's indicators: "
            f"{len((case.get('blast_radius') or {}).get('accounts', []))} more touched or were targeted by them."),
        row("RS.CO-02", "Internal and external stakeholders are notified of incidents", "met" if notified else "open",
            f"{len(notified)} notification(s) in the journal." if notified else
            "No notification recorded." + (" Deadlines: see clocks." if clocks else " Run case-zero clocks.")),
        row("RS.MI-01", "Incidents are contained", "met" if actions and not active else "partial" if actions else "open",
            f"{len(actions)} containment action(s) recorded." + (f" Still assumed active: {', '.join(a['user'] for a in active)}."
                                                                if active else "")),
        row("RS.MI-02", "Incidents are eradicated", "met" if vstatus == "pass" else "partial" if vstatus else "open",
            {"pass": "Cleanup check passed on logs collected afterwards.", "fail": "Cleanup check failed.",
             "unknown": "Cleanup check could not decide every item."}.get(vstatus or "", "No cleanup check yet: case-zero verify.")),
        row("RC.RP-05", "The integrity of restored assets is verified, systems and services are restored",
            "met" if vstatus == "pass" else "open",
            "Verified by the cleanup check." if vstatus == "pass" else "Confirm accounts, rules and apps are back to normal."),
        row("RC.RP-06", "The end of incident recovery is declared", "open", "A person declares it, with the criteria used."),
        row("RC.CO-03", "Recovery activities and progress are communicated", "open", "Who was told, and when."),
    ]


def markdown(case: dict[str, Any], journal: list[dict[str, Any]], aware: datetime | None = None,
             verify: dict[str, Any] | None = None, custody: bool = False, clocks: dict[str, Any] | None = None) -> str:
    domain = ", ".join(case.get("scope", {}).get("tenant_domains", [])) or "the tenant"
    lines = [f"# Post-incident review: {domain}", "",
             f"Draft from Case Zero {case.get('tool', {}).get('version', '')}, case fingerprint `{case.get('case_sha256', '')}`. "
             "Every fact cites its records; questions are for the review meeting.", "",
             "## Summary", "", case.get("verdict_text", ""), ""]
    root = (case.get("posture") or {}).get("root_cause")
    if root:
        lines += [f"**Root cause:** {root}", ""]
    rows = timeline(case, journal, aware, verify)
    lines += ["## Executive timeline", "", "| When (UTC) | Phase | What | Records |", "|---|---|---|---|"]
    lines += [f"| {_short(r['at'])} | {r['phase']} | {r['what'].replace('|', '/')} | {', '.join(f'`{e}`' for e in r['evidence'][:3])} |"
              for r in rows]
    first = next((r for r in rows if r["phase"] == "Initial access"), None)
    detect = next((r for r in rows if r["phase"] == "Detection"), None)
    contain = next((r for r in rows if r["phase"] == "Response"), None)
    if first and detect:
        lines += ["", f"Time to detect: {_hours(first['at'], detect['at'])}."]
    if detect and contain:
        lines += [f"Time to first response: {_hours(detect['at'], contain['at'])}."]
    found = techniques(case)
    if found:
        lines += ["", "## Techniques (MITRE ATT&CK)", "", "| Technique | Name | Detections |", "|---|---|---|"]
        lines += [f"| {t['id']} | {t['name']} | {', '.join(t['detections'])} |" for t in found]
        lines += ["", "Open `attack-layer.json` in the ATT&CK Navigator for the matrix view."]
    controls = (case.get("posture") or {}).get("controls", [])
    if controls:
        lines += ["", "## What would have stopped it", "", "| Control | Status | How to close it |", "|---|---|---|"]
        lines += [f"| {c['title']} | {c['status_text']} | {c['how']} |" for c in controls]
    lines += ["", "## NIST CSF 2.0: Respond and Recover", "", "| Outcome | | Status | What the records show |", "|---|---|---|---|"]
    lines += [f"| {o['id']} | {o['outcome']} | {o['status']} | {o['shows'].replace('|', '/')} |"
              for o in csf_outcomes(case, journal, verify, custody, clocks)]
    if clocks:
        lines += ["", "## Reporting deadlines", ""]
        lines += [f"* {r['name']}: {d['report']} due {d['due_local'] or 'not started'}" for r in clocks["regimes"] for d in r["deadlines"]]
    gaps = case.get("cannot_determine", [])
    if gaps:
        lines += ["", "## What the logs could not tell us", ""] + [
            f"* **{g['topic']}:** {g['detail']}" if isinstance(g, dict) else f"* {g}" for g in gaps[:12]]
    lines += ["", "## For the review meeting", "",
              "* What went well, and what slowed the response?",
              "* Which of the controls above will be closed, by whom, and by when?",
              "* Were the right people told in time? Check the reporting deadlines.",
              "* What would have detected this sooner?", ""]
    return "\n".join(lines)


def _hours(start: str, end: str) -> str:
    a = datetime.fromisoformat(start.replace("Z", "+00:00"))
    b = datetime.fromisoformat(end.replace("Z", "+00:00"))
    hours = (b - a).total_seconds() / 3600
    return f"{hours:.1f} hours" if hours < 72 else f"{hours / 24:.1f} days"
