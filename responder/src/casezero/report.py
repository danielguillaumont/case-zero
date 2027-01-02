"""Render a case as one self-contained HTML file.

The report is meant to be emailed to a business owner, attached to an
insurance claim or handed to an IR firm, and printed to PDF from any browser.
It has no external assets. Every value that came from a log is escaped,
because log content is attacker-controlled.
"""

from __future__ import annotations

import html
import json
import re
from datetime import datetime, timedelta
from typing import Any

from casezero.brand import DARK, FONT, LIGHT, MARK, TOKENS
from casezero.detections import OAUTH_GRANTS
from casezero.safe_text import terminal

PHASE_LABEL = {
    "reconnaissance": "Reconnaissance",
    "resource_development": "Resource development",
    "execution": "Execution",
    "privilege_escalation": "Privilege escalation",
    "credential_access": "Credential access",
    "discovery": "Discovery",
    "lateral_movement": "Lateral movement",
    "command_and_control": "Command and control",
    "initial_access": "Initial access",
    "persistence": "Persistence",
    "defense_evasion": "Defense evasion",
    "collection": "Collection",
    "exfiltration": "Exfiltration",
    "impact": "Impact",
}
HOST_QUESTIONS = (
    ("compromised", "Was the host compromised?"),
    ("first_access", "What was the first serious alert?"),
    ("mfa_bypass", "Which accounts were involved?"),
    ("persistence", "What did they set up to keep access?"),
    ("touched", "How far did the attack get?"),
    ("still_active", "Is it still a risk?"),
)
APP_QUESTIONS = (
    ("compromised", "Is someone else using this application's secret?"),
    ("first_access", "When did they first use it?"),
    ("mfa_bypass", "How did they get past MFA?"),
    ("persistence", "What keeps them in?"),
    ("touched", "What did they touch?"),
    ("still_active", "Are they still in?"),
)
QUESTIONS = (
    ("compromised", "Was the account compromised?"),
    ("first_access", "When and how did the attacker first get in?"),
    ("mfa_bypass", "How did they get past MFA?"),
    ("persistence", "What did they set up to keep access?"),
    ("touched", "What did they touch?"),
    ("read", "What did they read?"),
    ("still_active", "Are they still in?"),
)


def e(value: Any) -> str:
    # Invisible and direction-changing characters are shown as markers, never rendered (Trojan Source).
    return html.escape(terminal(value), quote=True)


def defang(value: str) -> str:
    return value.replace(".", "[.]").replace("@", "[@]").replace("http", "hxxp")


def _time(value: str | None) -> str:
    return e(value.replace("T", " ").replace("Z", " UTC")) if value else "&mdash;"


def _evidence_links(ids: list[str], limit: int = 6) -> str:
    if not ids:
        return ""
    links = " ".join(f'<a class="ev" href="#ev-{e(i)}">{e(i.split(":", 1)[1][:8])}</a>' for i in ids[:limit])
    more = f' <span class="muted">+{len(ids) - limit} more</span>' if len(ids) > limit else ""
    return f'<div class="evrow"><span class="muted">Evidence</span> {links}{more}</div>'


def _verdict_class(verdict: str) -> str:
    return {"confirmed": "v-red", "likely": "v-orange", "possible": "v-yellow"}.get(verdict, "v-green")


def render(case: dict[str, Any]) -> str:
    scope = case["scope"]
    accounts = case["accounts"]
    affected = [a for a in accounts if a["verdict"] != "no_evidence"]
    domain = ", ".join(scope["tenant_domains"]) or "unknown tenant"

    anchors = {id(account): f"acct-{index}" for index, account in enumerate(affected, 1)}
    parts = [
        _head(f"Case Zero incident report: {domain}"),
        "",  # navigation, filled in once the sections exist
        '<main>',
        '<header class="top">',
        brand("incident report"),
        f'<h1>{e(domain)}</h1>',
        f'<p class="muted">Logs from {_time(scope["first_event"])} to {_time(scope["last_event"])} &middot; '
        f'{scope["events"]:,} events &middot; {scope["users"]} accounts</p>',
        '</header>',
        f'<section class="verdict {_verdict_class(case["verdict"])}">',
        f'<div class="vlabel">Overall verdict</div><div class="vtext">{e(case["verdict_text"])}</div>',
        f'<p>{_overview(case, affected)}</p>',
        _scope(case, affected),
        '</section>',
        _since_last_run(case),
        _plain(case),
        _executive(case, affected),
        _coverage(case),
        _trust(case),
        _timeline(case, affected, anchors),
    ]

    for account in affected:
        parts.append(_account_section(case, account, anchors[id(account)]))

    if not affected:
        parts.append('<section><h2>Accounts reviewed</h2><p>No account shows medium or high severity activity. '
                     'Low severity observations, if any, are listed in the appendix.</p></section>')

    parts.append(_click(case))
    parts.append(_money(case))
    parts.append(_spoofed(case))
    parts.append(_notify(case))
    parts.append(_blast(case))
    parts.append(_root_cause(case))
    parts.append(_leads(case))
    parts.append(_limitations(case))
    parts.append(_suppressed(case))
    parts.append(_indicators(case, affected))
    parts.append(_hunting(case))
    parts.append(_workbench(case))
    parts.append(_appendix(case))
    parts.append(_integrity(case))
    parts.append('</main>')
    parts.append(_script())
    parts.append('</body></html>')
    parts[1] = '<a class="skip" href="#main">Skip to the report</a>\n' + _nav(affected, anchors, "\n".join(parts))
    return accessible("\n".join(parts))


_TH = re.compile(r"<th(?=[ >])(?![^>]*\bscope=)")


def accessible(page: str) -> str:
    """Give the main landmark a target and every table header its scope (column in thead, row in tbody)."""
    page = page.replace("<main>", '<main id="main" tabindex="-1">', 1)

    def scoped(block: re.Match[str]) -> str:
        scope = "col" if block.group(1) == "thead" else "row"
        return _TH.sub(f'<th scope="{scope}"', block.group(0))

    return re.sub(r"<(thead|tbody)\b.*?</\1>", scoped, page, flags=re.S)


def _since_last_run(case: dict[str, Any]) -> str:
    d = case.get("since_last_run")
    if not d:
        return ""
    from casezero.diff import headline

    items = []
    for a in d["accounts"]["new"]:
        items.append(f'<li><strong>Newly at risk:</strong> {e(a["user"])} ({e(a["verdict"])})</li>')
    for a in d["accounts"]["changed"]:
        items.append(f'<li><strong>Verdict changed:</strong> {e(a["user"])}: {e(a["from"])} &rarr; {e(a["to"])}</li>')
    for a in d["accounts"]["cleared"]:
        items.append(f'<li><strong>Cleared:</strong> {e(a["user"])} (was {e(a["verdict"])})</li>')
    for f in d["findings"]["new"][:20]:
        items.append(f'<li><strong>New finding:</strong> {_time(f["timestamp"])} {e(f["user"])}: {e(f["title"])}</li>')
    for h in d["footholds"]["new"]:
        items.append(f'<li><strong>New foothold:</strong> {e(h["user"])}: {e(h["what"])}</li>')
    for h in d["footholds"]["removed"]:
        items.append(f'<li><strong>Foothold no longer seen:</strong> {e(h["user"])}: {e(h["what"])}</li>')
    if d["indicators"]["new"]:
        items.append(f'<li><strong>New indicators:</strong> {e(", ".join(defang(i) for i in d["indicators"]["new"][:20]))}</li>')
    if d["people_to_warn"]["new"]:
        items.append(f'<li><strong>More people to warn:</strong> {e(", ".join(d["people_to_warn"]["new"][:20]))}</li>')
    return "\n".join([
        f'<section class="since {"v-red" if d["worse"] else "v-green"}" id="since"><h2>Since last run</h2>',
        f'<p>{e(headline(d))} <span class="muted">Previous run covered logs to {_time(d["previous"]["last_event"])}.</span></p>',
        f'<ul>{"".join(items)}</ul>' if items else "",
        '</section>',
    ])


def _plain(case: dict[str, Any]) -> str:
    """The first thing anyone reads: what happened and what to do, with no jargon and a box to tick for each step."""
    from casezero.plain import explain

    told = explain(case)
    parts = ['<section class="plain" id="plain"><h2>Start here</h2>', f'<p class="big">{e(told["headline"])}</p>']
    if told["detail"]:
        parts.append(f'<p>{e(told["detail"])}</p>')
    for person in told["people"]:
        if not person["story"]:
            continue
        title = f'What happened to {person["who"]}' if person["sure"] else f'What we saw for {person["who"]}'
        parts += [f'<h3>{e(title)}</h3><ul class="told">', *(f'<li>{e(s["text"])}{_evidence_links(s["evidence"], 1)}</li>' for s in person["story"]), '</ul>']
    if told["more"]:
        parts.append(f'<p class="muted">And {told["more"]} more account(s), listed below.</p>')
    if told["steps"]:
        key = e(case.get("case_sha256", "")[:16])
        parts.append(f'<h3>Do this now, in this order <span id="ticked" aria-live="polite"></span></h3><ol class="todo" data-case="{key}">')
        for number, step in enumerate(told["steps"], 1):
            link = f' <a href="{e(step["url"])}" target="_blank" rel="noopener noreferrer">Open the page</a>' if step["url"] else ""
            parts.append(f'<li><label><input type="checkbox" data-step="{number}"><span><strong>{e(step["do"])}</strong></span></label>'
                         f'<div class="where">{e(step["where"])}.{link}</div><div class="muted">Why: {e(step["why"])}</div></li>')
        parts.append('</ol>')
    if told["terms"]:
        parts += ['<details class="terms"><summary>Words used here</summary><dl>', *(f'<dt>{e(t)}</dt><dd>{e(d)}</dd>' for t, d in told["terms"].items()), '</dl></details>']
    parts.append('</section>')
    return "\n".join(parts)


def _executive(case: dict[str, Any], affected: list[dict[str, Any]]) -> str:
    """One printable page for the owner, the insurer or counsel: what happened, impact, what is done and open."""
    if not affected:
        return ""
    starts = sorted(a["first_attacker_activity"] for a in affected if a.get("first_attacker_activity"))
    ends = sorted(a["last_attacker_activity"] for a in affected if a.get("last_attacker_activity"))
    compromised = [a["user"] or "(account not named in the logs)" for a in affected if a["verdict"] == "confirmed"]
    suspected = [a["user"] or "(account not named in the logs)" for a in affected if a["verdict"] != "confirmed"]
    reads = sum(a["answers"]["touched"].get("mail_reads", 0) for a in affected)
    sent = sum(a["answers"]["touched"].get("emails_sent", 0) for a in affected)
    files = sum(a["answers"]["touched"].get("file_operations", 0) for a in affected)
    persistence = sum(len(a["answers"]["persistence"].get("items", [])) for a in affected)
    still = [a["user"] or "(account not named in the logs)" for a in affected
             if a["answers"]["still_active"]["answer"].startswith("Assume yes")]
    exposed = [r["user"] or "(account not named in the logs)" for r in case.get("blast_radius", {}).get("accounts", []) if r["relation"] != "compromised"]

    facts = []
    if starts:
        facts.append(("When", f"{_time(starts[0])} to {_time(ends[-1])}" if ends else _time(starts[0])))
    facts.append(("Accounts compromised", ", ".join(compromised) or "none confirmed"))
    if suspected:
        facts.append(("Accounts suspected", ", ".join(suspected)))
    if exposed:
        facts.append(("Other accounts touched by the same attacker", ", ".join(exposed)))
    facts.append(("What the attacker did", f"{reads} mailbox read(s), {sent} email(s) sent, {files} file operation(s)"))
    exposed = sum(len(a["answers"].get("read", {}).get("messages", [])) for a in affected)
    synced = sum(len(a["answers"].get("read", {}).get("folders_synced", [])) for a in affected)
    if exposed or synced:
        facts.append(("Mail exposed", f"{exposed} message(s) opened" + (f", {synced} folder(s) downloaded whole" if synced else "")
                      + ". Listed in exposure.csv for the breach-notification review."))
    facts.append(("Footholds left behind", f"{persistence} (inbox rules, forwarding, app consents, MFA methods and similar)"))
    facts.append(("Attacker may still have access", ", ".join(still) if still else "No sign of it after the last cleanup step in the logs"))

    actions: list[str] = []
    for account in affected:
        for step in account["remediation"]:
            text = step["step"] if len(affected) == 1 else f"{step['step']} ({account['user']})"
            if text not in actions:
                actions.append(text)
    rows = "".join(f"<tr><th>{e(k)}</th><td>{e(v)}</td></tr>" for k, v in facts)
    todo = "".join(f"<li>{e(a)}</li>" for a in actions[:8])
    more = f'<p class="muted">+{len(actions) - 8} more steps in the account sections.</p>' if len(actions) > 8 else ""
    return "\n".join([
        '<section class="exec" id="summary"><h2>Executive summary</h2>',
        f'<table class="grid exec-facts"><tbody>{rows}</tbody></table>',
        '<h3>Open actions</h3>', f'<ol>{todo}</ol>', more,
        f'<p class="muted">{len(case["cannot_determine"])} question(s) these logs cannot answer are listed under '
        '"What these logs cannot tell us". Run <code>case-zero verify</code> on fresh logs after cleanup to prove '
        'each action took effect.</p>',
        '</section>',
    ])


COVERAGE_MARK = {"ok": ("v-green", "OK"), "warn": ("v-yellow", "Check"), "missing": ("v-red", "Missing")}


def _coverage(case: dict[str, Any]) -> str:
    cov = case.get("coverage")
    if not cov:
        return ""
    rows = []
    for item in cov["checks"]:
        css, label = COVERAGE_MARK[item["status"]]
        rows.append(f'<tr><td>{e(item["check"])}</td><td><span class="pill {css}">{label}</span></td>'
                    f'<td>{e(item["detail"])}</td></tr>')
    gaps = [f'<li>{e(info["label"])}: no records from {_time(g["from"])} to {_time(g["to"])} ({g["hours"]} h)</li>'
            for info in cov["sources"].values() for g in info["gaps"]]
    worst = {item["status"] for item in cov["checks"]}
    lead = ("Every log source and key field is present." if worst == {"ok"} else
            "Some evidence is missing or thin. Read the items marked below before relying on a negative answer.")
    return "\n".join([
        '<section class="coverage" id="coverage"><h2>What the evidence covers</h2>', f'<p class="muted">{lead}</p>',
        '<table class="grid"><thead><tr><th>Evidence</th><th>Status</th><th>Detail</th></tr></thead>',
        f'<tbody>{"".join(rows)}</tbody></table>',
        f'<h3>Gaps</h3><ul>{"".join(gaps)}</ul>' if gaps else "",
        '</section>',
    ])


TRUST_MARK = {"intact": ("v-green", "Intact"), "questionable": ("v-yellow", "Questionable"), "tampered": ("v-red", "Tampered")}


def _trust(case: dict[str, Any]) -> str:
    trust = case.get("trust")
    if not trust:
        return ""
    css, label = TRUST_MARK[trust["level"]]
    items = "".join(f'<li><span class="pill {TRUST_MARK[i["level"]][0]}">{TRUST_MARK[i["level"]][1]}</span> '
                    f'<strong>{e(i["title"])}.</strong> {e(i["detail"])}</li>' for i in trust["issues"])
    return "\n".join([
        '<section class="coverage" id="trust"><h2>Can these logs be trusted?</h2>',
        f'<p><span class="pill {css}">{label}</span> {e(trust["headline"])}</p>',
        f'<ul>{items}</ul>' if items else "",
        '</section>',
    ])


def _leads(case: dict[str, Any]) -> str:
    """Sessions no rule flagged that this tenant's own profiles find very unusual."""
    leads = case.get("leads") or []
    if not leads:
        return ""
    rows = []
    for lead in leads:
        why = [f'{r["feature"]} {r["value"]} ({r["bits"]} bits)' for r in lead["reasons"]]
        why += [f'{c["from"]} then {c["to"]} ({c["bits"]} bits)' for c in lead["chain"][:2]]
        actions = ", ".join(f"{count} {kind}" for kind, count in lead["actions"].items())
        rows.append(
            f'<tr><td>{e(lead["user"])}{" <span class=\"pill v-yellow\">flagged account</span>" if lead["account_flagged"] else ""}</td>'
            f'<td>{_time(lead["start"])}</td><td><code>{e(lead["ip"] or "")}</code></td><td>{e(actions)}</td>'
            f'<td class="n">{lead["bits"]}</td><td>{e("; ".join(why))}{_evidence_links(lead["evidence"], 4)}</td></tr>')
    return "\n".join([
        '<section id="leads"><h2>Leads: unusual, but no rule fired</h2>',
        '<p class="muted">Sessions this tenant\'s own history finds very unusual: the network, country, client or time '
        'for this user, and the order of actions for this tenant, scored in bits of surprise. A lead is not a finding '
        'and changes no verdict: open the evidence and decide.</p>',
        '<table><thead><tr><th>Account</th><th>Start</th><th>Address</th><th>What happened</th><th>Bits</th>'
        '<th>Why it stands out</th></tr></thead><tbody>', *rows, '</tbody></table>',
        '</section>',
    ])


POSTURE_MARK = {"gap": ("v-red", "Gap confirmed"), "partial": ("v-yellow", "Partly in place"),
                "in_place": ("v-green", "In place"), "not_in_export": ("v-orange", "Check by hand")}


def _root_cause(case: dict[str, Any]) -> str:
    posture = case.get("posture")
    if not posture or not (posture["controls"] or posture["checks"]):
        return ""
    root = posture.get("root_control")
    rows = "".join(
        f'<tr><td>{"<strong>" if c["control"] == root else ""}{e(c["title"])}{"</strong>" if c["control"] == root else ""}'
        f'<br><span class="muted">{e(c["stops"])}</span></td>'
        f'<td><span class="pill {POSTURE_MARK[c["status"]][0]}">{POSTURE_MARK[c["status"]][1]}</span></td>'
        f'<td>{e(c["shows"])}</td><td>{e(c["how"])}</td><td>{e(", ".join(c["accounts"]))}</td></tr>'
        for c in posture["controls"]
    )
    extra = [c for c in posture["checks"] if c["control"] not in {x["control"] for x in posture["controls"]}]
    checks = "".join(
        f'<tr><td>{e(c["title"])}</td><td><span class="pill {POSTURE_MARK[c["status"]][0]}">{POSTURE_MARK[c["status"]][1]}</span></td>'
        f'<td>{e(c["shows"])}</td><td>{e(c["how"])}</td></tr>'
        for c in extra
    )
    source = ("Checked against the tenant configuration exported with the logs ("
              f'{e(", ".join(posture["configuration_files"]))}).' if posture["configuration"] else
              "The evidence carries no tenant configuration, so each control is marked for checking by hand. "
              "Run <code>case-zero collect</code> with Policy.Read.All to have these checked for you.")
    head = '<th>Control</th><th>Status</th><th>What the tenant shows</th><th>How to close it</th>'
    return "\n".join([
        '<section id="rootcause"><h2>Root cause and what would have stopped it</h2>',
        f'<p class="lead">{e(posture["root_cause"])}</p>' if posture["root_cause"] else '',
        f'<p class="muted">{source}</p>',
        (f'<table class="grid"><thead><tr>{head}<th>Accounts</th></tr></thead><tbody>{rows}</tbody></table>') if rows else '',
        (f'<h3>Other hardening checks</h3><table class="grid"><thead><tr>{head}</tr></thead><tbody>{checks}</tbody></table>')
        if checks else '',
        '</section>',
    ])


def _nav(affected: list[dict[str, Any]], anchors: dict[int, str], body: str) -> str:
    links = [("since", "Since last run"), ("plain", "Start here"), ("summary", "Summary"), ("coverage", "Coverage"), ("trust", "Trust")]
    if affected:
        links.append(("timeline", "Timeline"))
    links += [(anchors[id(a)], (a["user"] or "?").split("@")[0]) for a in affected[:6]]
    links += [("click", "The click"), ("money", "Money"), ("spoofed", "Spoofed"), ("notify", "Warn"), ("blast", "Blast radius"), ("rootcause", "Root cause"), ("leads", "Leads"), ("limits", "Limits"), ("indicators", "Indicators"), ("hunt", "Hunt"),
              ("workbench", "Workbench"), ("evidence", "Evidence")]
    items = "".join(f'<a href="#{e(anchor)}">{e(label)}</a>' for anchor, label in links if f'id="{anchor}"' in body)
    return (
        f'<nav class="bar" aria-label="Report sections"><span class="brand">{MARK}<b>Case Zero</b></span>'
        f'<div class="links">{items}</div>'
        '<input id="q" type="search" placeholder="Search IP, rule, subject, account" aria-label="Search the report">'
        '<button id="theme" type="button" title="Switch light or dark" aria-label="Switch light or dark">Theme</button></nav>'
    )


def _timeline(case: dict[str, Any], affected: list[dict[str, Any]], anchors: dict[int, str]) -> str:
    """Every account's storyline merged into one filterable timeline."""
    if not affected:
        return ""
    steps = []
    for account in affected:
        for item in account["storyline"]:
            steps.append((item["timestamp"] or "", account, item))
    steps.sort(key=lambda step: (step[0], step[1]["user"] or ""))
    rows, accounts, phases, sources = [], set(), set(), set()
    for number, (_, account, item) in enumerate(steps, 1):
        user = account["user"] or "?"
        item_sources = sorted({ref.split(":", 1)[0] for ref in item["evidence"]})
        accounts.add(user)
        phases.add(item["phase"])
        sources.update(item_sources)
        cited = [case["evidence"].get(ref) or {} for ref in item["evidence"]]
        clues = {str(v) for ev in cited for v in (ev.get("ip"), ev.get("user_agent"), ev.get("operation")) if v}
        text = " ".join([user, item["title"], item["summary"], item["phase"], *item_sources, *sorted(clues)]).lower()
        rows.append(
            f'<li id="step-{number}" class="sev-{e(item["severity"])}" data-account="{e(user)}" '
            f'data-phase="{e(item["phase"])}" data-severity="{e(item["severity"])}" '
            f'data-source="{e(" ".join(item_sources))}" data-text="{e(text)}">'
            f'<div class="when">{_time(item["timestamp"])}<a class="anchor" href="#step-{number}" '
            f'title="Link to this step">#</a></div>'
            f'<div class="what"><span class="phase">{e(PHASE_LABEL.get(item["phase"], item["phase"]))}</span> '
            f'<span class="sev">{e(item["severity"])}</span> <strong>{e(item["title"])}</strong> '
            f'<a class="who" href="#{e(anchors[id(account)])}">{e(user)}</a>'
            f'<p>{e(item["summary"])}</p>{_evidence_links(item["evidence"])}</div></li>'
        )

    def select(name: str, label: str, values: list[tuple[str, str]]) -> str:
        options = "".join(f'<option value="{e(v)}">{e(t)}</option>' for v, t in values)
        return f'<label>{e(label)} <select data-filter="{name}"><option value="">All</option>{options}</select></label>'

    return "\n".join([
        '<section id="timeline"><h2>Attack timeline</h2>',
        '<p class="muted">Every step across all affected accounts, in order. Filter it, or search from the bar above; '
        'each step links to its records.</p>',
        '<div class="filters">',
        select("account", "Account", [(a, a) for a in sorted(accounts)]),
        select("phase", "Phase", [(p, PHASE_LABEL.get(p, p)) for p in sorted(phases)]),
        select("severity", "Severity", [(v, v) for v in ("high", "medium", "low", "info")]),
        select("source", "Log", [(v, v) for v in sorted(sources)]),
        f'<span class="count" aria-live="polite"><span id="shown">{len(rows)}</span> of {len(rows)} steps</span>',
        '<button id="clear" type="button">Clear</button>',
        '</div>',
        '<ol class="story timeline">', *rows, '</ol>',
        '<p class="none muted" hidden>No step matches these filters.</p>',
        '</section>',
    ])


def _moment(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _length(minutes: float) -> str:
    if minutes < 1:
        return "under a minute"
    days, rest = divmod(round(minutes), 1440)
    hours, mins = divmod(rest, 60)
    parts = [f"{n} {unit}{'' if n == 1 else 's'}" for n, unit in ((days, "day"), (hours, "hour"), (mins, "minute")) if n]
    return " and ".join(parts[:2])


def _scope(case: dict[str, Any], affected: list[dict[str, Any]]) -> str:
    """The attack drawn to scale: every cited record over the whole log, then the attacker's part of it enlarged."""
    seen = [a for a in affected if a.get("first_attacker_activity") and a.get("last_attacker_activity")][:6]
    if not seen or not case["scope"]["first_event"] or not case["scope"]["last_event"]:
        return ""
    log_start, log_end = _moment(case["scope"]["first_event"]), _moment(case["scope"]["last_event"])
    start = min(_moment(a["first_attacker_activity"]) for a in seen)
    end = max(_moment(a["last_attacker_activity"]) for a in seen)
    log_start, log_end = min(log_start, start), max(log_end, end)
    whole, active = (log_end - log_start).total_seconds() / 60, (end - start).total_seconds() / 60
    if whole <= 0 or active <= 0:  # one moment is not a stretch of time, and may only be when the logs were collected
        return ""
    addresses = {ip for a in case["accounts"] for ip in a["attacker_ips"]}
    accused = {ref for a in seen for item in a["storyline"] if item["severity"] in ("high", "medium") for ref in item["evidence"]}
    records = [(_moment(ev["timestamp"]), ev["user"], ev["ip"] in addresses or ref in accused)
               for ref, ev in case["evidence"].items() if ev["timestamp"]]

    def ticks(moments: list[datetime], origin: datetime, minutes: float) -> str:
        spots = {round((m - origin).total_seconds() / 60 / minutes * 1000, 1) for m in moments}
        return "".join(f"M{x} 2v16" for x in sorted(x for x in spots if 0 <= x <= 1000))

    left = (start - log_start).total_seconds() / 60 / whole * 1000
    right = max(left + 4, (end - log_start).total_seconds() / 60 / whole * 1000)
    lanes = []
    for number, account in enumerate(seen):
        mine = [(at, theirs) for at, user, theirs in records if user == account["user"]]
        name = (account["user"] or "account not named").split("@")[0]
        beam = f'<path class="beam" d="M{left:.1f} 0H{right:.1f}V20H{left:.1f}Z"/>'
        lanes.append(f'<div class="lane"><span>{e(name)}</span><svg viewBox="0 0 1000 20" height="26" preserveAspectRatio="none">{beam}'
                     f'<path class="o" d="{ticks([at for at, theirs in mine if not theirs], log_start, whole)}"/>'
                     f'<path class="x" d="{ticks([at for at, theirs in mine if theirs], log_start, whole)}"/></svg></div>')

    # One short label per moment, placed from the right so that no line runs through an earlier label.
    moments: dict[str, str] = {}
    for account in seen:
        for item in account["storyline"]:
            at = item["timestamp"]
            if at and item["severity"] in ("high", "medium") and start <= _moment(at) <= end:
                moments[at] = min(moments.get(at, item["title"]), item["title"], key=len)
    notes = sorted((_moment(at), title if len(title) <= 54 else title[:53].rstrip() + "\u2026") for at, title in moments.items())
    long = active > 1440

    def width(text: str) -> float:  # percent of a typical page width
        return (len(text) * 6.6 + (104 if long else 58)) / 8.3

    margin = max(active * 0.04, 0.5)
    origin, span = start - timedelta(minutes=margin), active + 2 * margin
    for at, title in notes:  # leave room for the last labels
        ahead = (at - origin).total_seconds() / 60
        span = max(span, ahead / max(0.3, 1 - width(title) / 100))
    placed: list[tuple[float, float, int, str]] = []
    for at, title in reversed(notes):
        x = (at - origin).total_seconds() / 60 / span * 100
        under = [row for other, _, row, _ in placed if x <= other < x + width(title)]
        row = max(under) + 1 if under else 0
        if row > 4:
            continue
        stamp = at.strftime("%d %b %H:%M" if long else "%H:%M")
        placed.append((x, width(title), row, f'<div style="left:{x:.1f}%;padding-top:{4 + row * 22}px"><time>{stamp}</time>{e(title)}</div>'))
    labels = "".join(label for _, _, _, label in reversed(placed))
    height = 62 + 22 * (1 + max((row for _, _, row, _ in placed), default=-1)) + 6
    theirs = [at for at, user, hit in records if hit and start <= at <= end]
    return "\n".join([
        f'<figure class="scope"><figcaption>The logs cover {_length(whole)}. From the intruder\'s first action to the last: <b>{_length(active)}</b>.</figcaption>',
        f'<div aria-hidden="true"><div class="body ends"><span>{log_start:%d %b %Y}</span><span>{log_end:%d %b %Y}</span></div>', *lanes,
        f'<div class="body"><svg viewBox="0 0 1000 24" height="24" preserveAspectRatio="none"><path class="beam" d="M{left:.1f} 0H{right:.1f}L1000 24H0Z"/>'
        f'<path class="edge" d="M{left:.1f} 0 0 24M{right:.1f} 0 1000 24"/></svg>',
        f'<div class="zoom" style="height:{height}px"><svg viewBox="0 0 1000 20" height="36" preserveAspectRatio="none"><path class="x" d="{ticks(theirs, origin, span)}"/></svg>{labels}</div>',
        '</div></div></figure>',
    ])


def _haystack(event: dict[str, Any], details: str) -> str:
    """Lower-cased text the search box matches against for an evidence record."""
    parts = [event.get(k) or "" for k in ("operation", "user", "ip", "user_agent", "application", "source")]
    return " ".join([*parts, details[:4000]]).lower()


def _overview(case: dict[str, Any], affected: list[dict[str, Any]]) -> str:
    if not affected:
        return ("Case Zero ran every check that the provided logs allow and found no evidence of account compromise. "
                "Read the limitations below before treating this as an all-clear.")
    names = ", ".join(e(a["user"]) for a in affected)
    worst = affected[0]
    first = worst["answers"]["first_access"].get("timestamp")
    return (f"{len(affected)} account(s) affected: {names}. "
            + (f"Earliest attacker activity: {_time(first)}. " if first else "")
            + "The sections below answer the first-hour questions for each account, show the attacker's steps "
              "in order, and list what to do now. Every statement links to the log records it rests on.")


def _account_section(case: dict[str, Any], account: dict[str, Any], anchor: str = "") -> str:
    rows = []
    is_host = (account["user"] or "").startswith(("host:", "app:"))
    is_app = (account["user"] or "").startswith("app:")
    for key, question in (APP_QUESTIONS if is_app else HOST_QUESTIONS if is_host else QUESTIONS):
        answer = account["answers"][key]
        rows.append(
            f'<div class="qa"><div class="q">{e(question)}</div><div class="a">{e(answer["answer"])}'
            f'{_evidence_links(answer.get("evidence", []))}</div></div>'
        )
    story = []
    confidence = {(f["detection"], f["timestamp"], f["user"]): f.get("confidence") for f in case["findings"]}
    for item in account["storyline"]:
        c = confidence.get((item.get("detection"), item["timestamp"], account["user"]))
        badge = (f' <span class="conf" title="{e("; ".join(c["because"]) or "no strong signal")}">'
                 f'{round(c["value"] * 100)}% confident</span>') if c else ""
        story.append(
            f'<li class="sev-{e(item["severity"])}"><div class="when">{_time(item["timestamp"])}</div>'
            f'<div class="what"><span class="phase">{e(PHASE_LABEL.get(item["phase"], item["phase"]))}</span> '
            f'<span class="sev">{e(item["severity"])}</span> <strong>{e(item["title"])}</strong>{badge}'
            f'<p>{e(item["summary"])}</p>{_evidence_links(item["evidence"])}</div></li>'
        )
    fixes = []
    for index, step in enumerate(account["remediation"], 1):
        fixes.append(
            f'<li><label><input type="checkbox"> <strong>{e(step["step"])}</strong></label>'
            f'<div class="muted">{e(step["why"])}</div>'
            f'<div class="cmd"><code>{e(step["command"])}</code><button class="copy" type="button">Copy</button></div></li>'
        )
    return "\n".join([
        f'<section class="account" id="{anchor}"><h2>{e(account["user"])} <span class="pill {_verdict_class(account["verdict"])}">'
        f'{e(account["verdict_text"])}</span></h2>',
        '<h3>First-hour answers</h3>', '<div class="qas">', *rows, '</div>',
        '<h3>What happened, in order</h3>', '<ol class="story">', *story, '</ol>',
        _session(account),
        "" if is_host else _reading_list(account),
        "" if is_host else _baseline_split(case, account),
        '<h3>Do this now</h3>', '<ol class="fixes">', *fixes, '</ol>',
        '</section>',
    ])


def _session(account: dict[str, Any], limit: int = 30) -> str:
    """Everything done with the stolen session, in one list, whatever address each record shows."""
    session = account.get("session")
    if not session:
        return ""
    rows = "".join(
        f'<tr><td>{_time(s["at"])}</td><td>{e(s["service"])}</td><td>{e(s["what"])}{" &times;" + str(s["count"]) if s["count"] > 1 else ""}</td>'
        f'<td>{"<code>" + e(defang(s["ip"])) + "</code>" if s["ip"] else "<em>none recorded</em>"}</td><td>{_evidence_links(s["evidence"], 2)}</td></tr>'
        for s in session["steps"][:limit])
    hidden = session["found_by_link_only"]
    return "\n".join([
        '<h3>One stolen session, end to end</h3>',
        f'<p>{session["actions"]} action(s) carry the session or token the attacker held, across {e(", ".join(session["services"]))}.'
        + (f' <strong>{hidden} of them show no attacker address</strong>, so a search by IP address would have missed them.' if hidden else "")
        + (" The user was signed in to the same session: only what came from elsewhere, or from the attacker's own token, is counted."
           if session["shared_with_user"] else "") + '</p>',
        '<table class="grid"><thead><tr><th>Time</th><th>Service</th><th>What they did</th><th>Address</th><th>Evidence</th></tr></thead>'
        f'<tbody>{rows}</tbody></table>',
        f'<p class="muted">+{session["steps_total"] - limit} more steps in case.json.</p>' if session["steps_total"] > limit else "",
    ])


def _spoofed(case: dict[str, Any]) -> str:
    """Mail that claims to be internal and isn't. No account is taken, so it gets its own section, not a verdict."""
    found = [f for f in case["findings"] if f["detection"] == "mail.direct_send_spoof"]
    if not found:
        return ""
    rows = "".join(f'<tr><td>{_time(f["timestamp"])}</td><td>{e(f["facts"]["subject"])}</td><td><code>{e(defang(f["facts"]["from_ip"]))}</code></td>'
                   f'<td>{e(", ".join(f["facts"]["recipients"][:6]))}</td><td>{_evidence_links(f["evidence"], 3)}</td></tr>' for f in found)
    return "\n".join([
        '<section id="spoofed"><h2>Mail that only looks internal</h2>',
        '<p>These messages use your own addresses but entered from a network nobody in the tenant signs in from. Microsoft 365\'s '
        'Direct Send accepts mail like this with no account. Ask each recipient whether they opened it. If you recognize the '
        'sender (a scanner, a CRM), give it a connector instead. Then turn Direct Send off: '
        '<code>Set-OrganizationConfig -RejectDirectSend $true</code>.</p>',
        '<table class="grid"><thead><tr><th>First seen</th><th>Subject</th><th>Came from</th><th>Recipients</th><th>Evidence</th></tr></thead>'
        f'<tbody>{rows}</tbody></table></section>',
    ])


def _reading_list(account: dict[str, Any], limit: int = 25) -> str:
    read = account["answers"].get("read")
    if not read or not (read["messages"] or read["folders_synced"]):
        return ""
    rows = [f'<tr><td>{_time(f["first"])}</td><td>{e(f["folder"])}</td><td><strong>Whole folder downloaded</strong></td>'
            f'<td>{e(f["ip"] or "")}</td></tr>' for f in read["folders_synced"]]
    rows += [f'<tr><td>{_time(m["first"])}</td><td>{e(m["folder"] or "")}</td><td><code>{e(m["id"])}</code></td>'
             f'<td>{e(m["ip"] or "")}</td></tr>' for m in read["messages"][:limit]]
    total = len(read["messages"]) + len(read["folders_synced"])
    more = (f'<p class="muted">Showing {limit} of {len(read["messages"])} messages. The full list is in exposure.csv.</p>'
            if len(read["messages"]) > limit else '<p class="muted">Also in exposure.csv.</p>')
    warn = ('<p><strong>Auditing was throttled during the attack, so this list is incomplete.</strong></p>'
            if read["throttled"] else "")
    return "\n".join([
        f'<h3>What they read ({total})</h3>', warn,
        '<table class="grid"><thead><tr><th>First read</th><th>Folder</th><th>Message</th><th>IP</th></tr></thead>',
        f'<tbody>{"".join(rows)}</tbody></table>', more,
    ])


def _baseline_split(case: dict[str, Any], account: dict[str, Any]) -> str:
    profile = case["baselines"].get(account["user"]) or {}
    attacker = set(account["attacker_ips"])
    rows = []
    for row in profile.get("ip", [])[:20]:
        kind = "attacker" if row["value"] in attacker else ("normal" if row["established"] else "unusual")
        rows.append(
            f'<tr class="{kind}"><td>{e(row["label"])}</td><td>{e(kind)}</td><td>{row["days"]}</td>'
            f'<td>{row["count"]}</td><td>{_time(row["first_seen"])}</td><td>{_time(row["last_seen"])}</td></tr>'
        )
    agents = []
    for row in profile.get("ua_family", [])[:10]:
        agents.append(f'<tr class="{"normal" if row["established"] else "unusual"}"><td>{e(row["value"])}</td>'
                      f'<td>{"normal" if row["established"] else "unusual"}</td><td>{row["days"]}</td><td>{row["count"]}</td></tr>')
    return "\n".join([
        '<h3>Normal for this user vs the attacker</h3>',
        '<table class="grid"><thead><tr><th>IP address</th><th>Status</th><th>Days seen</th><th>Events</th>'
        '<th>First seen</th><th>Last seen</th></tr></thead><tbody>', *rows, '</tbody></table>',
        '<table class="grid narrow"><thead><tr><th>Sign-in client</th><th>Status</th><th>Days seen</th><th>Sign-ins</th>'
        '</tr></thead><tbody>', *agents, '</tbody></table>',
    ])


def _limitations(case: dict[str, Any]) -> str:
    items = "".join(f'<li><strong>{e(n["topic"])}.</strong> {e(n["detail"])}</li>' for n in case["cannot_determine"])
    return f'<section id="limits"><h2>What these logs cannot tell us</h2><ul class="limits">{items}</ul></section>'


RELATION_TEXT = {
    "compromised": "Compromised through the same attacker",
    "exposed": "Used from attacker infrastructure, not confirmed",
    "targeted": "Targeted: failed attempts only",
    "phished": "Received mail from a compromised account",
}


def _click(case: dict[str, Any]) -> str:
    clicks = case.get("clicks") or []
    if not clicks:
        return ""
    parts = ['<section class="notify" id="click"><h2>The click</h2>',
             '<p>Where it started: the phishing page each victim visited before the attacker signed in as them, and the '
             'email that carried it. Block the address, and warn everyone else who got the same email.</p>']
    for c in clicks:
        email = c.get("email")
        mail = (f'<li>Email from <code>{e(defang(email["sender"]))}</code>, subject <em>{e(email["subject"])}</em>, '
                f'received {_time(email["received"])}.</li>' if email else
                '<li>No email to this user just before the visit in the message trace.</li>')
        also = (f'<li><strong>Also received the lure:</strong> {e(", ".join(c["also_received"]))}.</li>'
                if c.get("also_received") else "")
        parts.append(
            f'<h3>{e(c["user"])}</h3><ul>'
            f'<li>Visited <code>{e(defang(c["url"] or c["host"]))}</code> at {_time(c["visited"])}, '
            f'{e(str(c.get("minutes_before_signin")))} minutes before the sign-in from <code>{e(c.get("signin_ip") or "?")}</code>.</li>'
            f'<li>Why it looks like phishing: {e("; ".join(c.get("reasons") or []))}.</li>{mail}{also}'
            f'</ul>{_evidence_links(c["evidence"], 6)}')
    parts.append('</section>')
    return "\n".join(parts)


def _money(case: dict[str, Any]) -> str:
    money = case.get("money")
    if not money or not (money["counterparties"] or money["lookalikes"]):
        return ""
    parts = ['<section class="notify" id="money"><h2>Money at risk</h2>', f'<p>{e(money["summary"])}']
    if money.get("recall_advice"):
        parts[-1] += f' <strong>{e(money["recall_advice"])}</strong>'
    parts[-1] += '</p>'
    if money["lookalikes"]:
        rows = "".join(
            f'<tr><td><code>{e(defang(l["domain"]))}</code></td><td>{e(l["imitates"])} ({e(l["imitated_party"])})</td>'
            f'<td>{e(l["reason"])}</td><td>{l["inbound"]} in, {l["outbound"]} out</td><td>{e(", ".join(l["staff"][:5]))}</td>'
            f'<td>{_time(l["first_seen"])}</td><td>{_evidence_links(l["evidence"], 3)}</td></tr>'
            for l in money["lookalikes"])
        parts += ['<h3>Lookalike domains</h3>',
                  '<table class="grid"><thead><tr><th>Domain</th><th>Imitates</th><th>Why</th><th>Messages</th>'
                  f'<th>Staff in the thread</th><th>First seen</th><th>Evidence</th></tr></thead><tbody>{rows}</tbody></table>']
    if money["counterparties"]:
        rows = "".join(
            f'<tr><td>{e(defang(r["party"]))}</td><td>{e("; ".join(r["roles"]))}</td><td>{_time(r["first"])}</td>'
            f'<td>{e("; ".join(r["subjects"][:2]))}</td><td>{e(r["action"])}</td></tr>'
            for r in money["counterparties"])
        parts += ['<h3>Who to call</h3>',
                  '<table class="grid"><thead><tr><th>Party</th><th>Why</th><th>First contact</th><th>Subject</th>'
                  f'<th>What to do</th></tr></thead><tbody>{rows}</tbody></table>',
                  '<p class="muted">Also in counterparties.csv.</p>']
    parts.append('</section>')
    return "\n".join(parts)


def _notify(case: dict[str, Any]) -> str:
    notify = case.get("notify")
    sent = sum(m["count"] for m in case.get("blast_radius", {}).get("messages_sent", []))
    if not notify or not (notify["messages"] or sent):
        return ""
    people = notify["people"]
    if not people:
        hint = ("No trace row matched the attacker's messages." if notify["trace_present"] else
                "Add a message trace export (Get-MessageTraceV2) to the evidence to list every recipient.")
        return (f'<section id="notify"><h2>People to warn</h2><p>The attacker sent {len(notify["messages"])} message(s). '
                f'{e(hint)}</p></section>')
    rows = []
    for person in people:
        tags = (["compromised"] if person["compromised"] else []) + (["internal"] if person["internal"] else ["external"])
        rows.append(f'<tr><td>{e(person["address"])}</td><td>{e(", ".join(tags))}</td><td>{person["messages"]}</td>'
                    f'<td>{_time(person["first"])}</td><td>{e("; ".join(person["subjects"][:3]))}</td>'
                    f'<td>{e(", ".join(person["statuses"][:3]))}</td></tr>')
    external = sum(not p["internal"] for p in people)
    unmatched = sum(not m["recipients"] for m in notify["messages"])
    return "\n".join([
        '<section class="notify" id="notify"><h2>People to warn</h2>',
        f'<p>{len(people)} recipient(s) of the attacker\'s mail, {external} outside the organization. Warn them by phone '
        'or a channel the attacker can\'t reach, and ask external recipients to hold any payment change.'
        + (f' {unmatched} attacker message(s) had no matching trace row.' if unmatched else "") + '</p>',
        '<table class="grid"><thead><tr><th>Recipient</th><th>Who</th><th>Messages</th><th>First</th><th>Subject</th>'
        '<th>Delivery</th></tr></thead>', f'<tbody>{"".join(rows)}</tbody></table>',
        '<p class="muted">Also in notify.csv.</p></section>',
    ])


def _blast(case: dict[str, Any]) -> str:
    blast = case.get("blast_radius")
    if not blast or not (blast["indicators"]["ips"] or blast["indicators"]["oauth_app_ids"]):
        return ""
    rows = "".join(
        f'<tr><td>{e(r["user"])}</td><td>{e(RELATION_TEXT[r["relation"]])}</td>'
        f'<td>{r["successful_signins"]} ok / {r["failed_signins"]} failed / {r["other_operations"]} other</td>'
        f'<td>{", ".join("<code>" + e(defang(i)) + "</code>" for i in r["indicators"])}</td>'
        f'<td>{e(", ".join(r["linked_to"]))}</td><td>{_evidence_links(r["evidence"])}</td></tr>'
        for r in blast["accounts"]
    )
    targeted = [r for r in blast["accounts"] if r["relation"] == "targeted"]
    sent = "".join(
        f'<li>{e(m["user"])} sent {m["count"]} message(s) from attacker infrastructure. Run a message trace to find '
        f'who received them: <code>Get-MessageTraceV2 -SenderAddress \'{e(m["user"])}\' -StartDate (Get-Date).AddDays(-10)</code> '
        f'{_evidence_links(m["evidence"])}</li>'
        for m in blast["messages_sent"]
    )
    indicators = ", ".join(f"<code>{e(defang(i))}</code>" for i in blast["indicators"]["ips"] + blast["indicators"]["oauth_app_ids"])
    return "\n".join([
        '<section id="blast"><h2>Blast radius</h2>',
        f'<p>Case Zero took every indicator confirmed on {e(", ".join(blast["origin_accounts"]) or "the compromised accounts")} '
        f'({indicators}) and searched every other account in these logs for it.</p>',
        ('<table class="grid"><thead><tr><th>Account</th><th>Relation</th><th>Sign-ins and activity</th><th>Indicators</th>'
         f'<th>Linked to</th><th>Evidence</th></tr></thead><tbody>{rows}</tbody></table>') if rows else
        '<p>No other account in these logs touched the attacker\'s infrastructure or apps.</p>',
        (f'<p class="muted">{len(targeted)} account(s) were only targeted. Check that each has MFA enforced and '
         'reset any password that may be reused.</p>') if targeted else '',
        f'<h3>Mail sent by the attacker</h3><ul>{sent}</ul>' if sent else '',
        '</section>',
    ])


def _suppressed(case: dict[str, Any]) -> str:
    allow = case.get("allowlist")
    items = case.get("suppressed") or []
    if not allow:
        return ""
    rules = {r["id"]: r for r in allow["rules"]}
    rows = "".join(
        f'<tr><td>{_time(s["timestamp"])}</td><td>{e(s["user"])}</td><td><span class="sev {e(s["severity"])}">{e(s["severity"])}</span> '
        f'{e(s["summary"])}</td><td><code>{e(s["suppressed_by"])}</code> {e(s["reason"])}</td><td>{_evidence_links(s["evidence"])}</td></tr>'
        for s in items
    )
    rule_rows = "".join(
        f'<li><code>{e(r["id"])}</code> {e(r["reason"])} <span class="muted">({e(r["scope"])})</span></li>' for r in rules.values()
    )
    body = (
        '<table class="grid"><thead><tr><th>Time</th><th>Account</th><th>Finding</th><th>Allowlist rule</th><th>Evidence</th></tr>'
        f'</thead><tbody>{rows}</tbody></table>' if items else '<p>No finding matched the allowlist.</p>'
    )
    return "\n".join([
        f'<section id="suppressed"><h2>Suppressed by the allowlist ({len(items)})</h2>',
        '<p class="muted">These findings matched a rule the analyst marked as expected, so they do not count toward any verdict. '
        f'They are listed so the tuning can be reviewed. Allowlist <code>{e(allow.get("file"))}</code>, '
        f'sha256 <code>{e((allow.get("sha256") or "")[:16])}</code>.</p>',
        body,
        f'<details><summary>Rules ({len(rules)})</summary><ul>{rule_rows}</ul></details>',
        '</section>',
    ])


def _indicators(case: dict[str, Any], affected: list[dict[str, Any]]) -> str:
    rows = []
    for ip, info in case["ip_context"].items():
        if not info:
            continue
        rows.append(f'<tr><td><code>{e(defang(ip))}</code></td><td>{e(info.get("org") or "")}</td>'
                    f'<td>{e("AS" + str(info["asn"]) if info.get("asn") else "")}</td><td>{e(info.get("country") or "")}</td>'
                    f'<td>{"yes" if info.get("hosting") else "no" if info.get("hosting") is False else "unknown"}</td></tr>')
    extra = []
    for finding in case["findings"]:
        facts = finding["facts"]
        for address in facts.get("forward_targets") or ([facts["forward_to"]] if facts.get("forward_to") else []):
            item = f'<li>Forwarding address <code>{e(defang(address))}</code></li>'
            if item not in extra:
                extra.append(item)
        if finding["detection"] in OAUTH_GRANTS:
            extra.append(f'<li>OAuth app <code>{e(facts.get("app"))}</code> (app ID <code>{e(facts.get("app_id"))}</code>)</li>')
        if finding["detection"] == "signin.scripted_client":
            extra.append(f'<li>User agent <code>{e(facts.get("user_agent"))}</code></li>')
        if finding["detection"] in ("mailbox.suspicious_inbox_rule", "mailbox.rule_in_place") and finding["severity"] != "low":
            item = f'<li>Inbox rule named <code>{e(facts.get("rule_name"))}</code></li>'
            if item not in extra:
                extra.append(item)
    if not rows and not extra:
        return ""
    return "\n".join([
        '<section id="indicators"><h2>Indicators</h2><p class="muted">Defanged so they can be pasted safely.</p>',
        '<table class="grid"><thead><tr><th>IP</th><th>Network</th><th>ASN</th><th>Country</th><th>Hosting/VPN</th></tr>'
        '</thead><tbody>', *rows, '</tbody></table>',
        f'<ul>{"".join(dict.fromkeys(extra))}</ul></section>',
    ])


def _hunting(case: dict[str, Any]) -> str:
    from casezero.hunt import queries

    found = queries(case)
    if not found:
        return ""
    items = []
    for q in found:
        items.append(
            f'<details class="hunt"><summary><span class="phase">{e(q["platform"])}</span> {e(q["title"])}</summary>'
            f'<p class="muted">{e(q["why"])}</p>'
            f'<div class="cmd"><code>{e(q["query"].rstrip())}</code><button class="copy" type="button">Copy</button></div></details>'
        )
    return "\n".join([
        '<section id="hunt"><h2>Hunt past the export</h2>',
        '<p class="muted">Ready-to-run queries built from this case\'s indicators, for Defender XDR advanced hunting, '
        'Sentinel and the Purview audit log. They reach before and after this export and into other tenants. '
        'The same queries are in hunting.md.</p>',
        *items,
        '</section>',
    ])


PIVOTS = (("account", "Account"), ("ip", "IP"), ("asn", "Network"), ("session", "Session"), ("app", "App"),
          ("host", "Host"), ("message", "Message"))


def _pivot_values(case: dict[str, Any], event: dict[str, Any]) -> dict[str, str]:
    details = event.get("details") or {}
    info = case.get("ip_context", {}).get(event.get("ip") or "") or {}
    asn = f"AS{info['asn']} {info.get('org') or ''}".strip() if info.get("asn") else ""
    return {
        "account": str(event.get("user") or ""),
        "ip": str(event.get("ip") or ""),
        "asn": asn,
        "session": str(details.get("session_id") or ""),
        "app": str(details.get("app_id") or event.get("application") or ""),
        "host": str(details.get("host") or ""),
        "message": str(details.get("message_id") or details.get("internet_message_id") or ""),
    }


def _workbench(case: dict[str, Any]) -> str:
    """Every cited record on one timeline across sources, with one-click pivots on any value."""
    events = sorted(case["evidence"].items(), key=lambda item: (item[1]["timestamp"] or "", item[0]))
    if not events:
        return ""
    rows = []
    for event_id, event in events:
        values = _pivot_values(case, event)
        attrs = " ".join(f'data-{k}="{e(v)}"' for k, v in values.items())
        cells = "".join(
            f'<td>{f"<button class=pv data-k={e(k)} data-v=\"{e(v)}\" title=\"Show everything with this {e(label.lower())}\">{e(v[:48])}</button>" if v else ""}</td>'
            for k, label in PIVOTS for v in [values[k]])
        rows.append(f'<tr {attrs} data-id="{e(event_id)}" data-time="{e(event["timestamp"])}" data-source="{e(event["source"])}" '
                    f'data-op="{e(event["operation"])}"><td><input type="checkbox" aria-label="Select record"></td>'
                    f'<td>{_time(event["timestamp"])}</td><td>{e(event["source"])}</td><td>{e(event["operation"])}</td>'
                    f'{cells}<td><a class="ev" href="#ev-{e(event_id)}">{e(event_id.split(":", 1)[-1][:8])}</a></td></tr>')
    head = "".join(f"<th>{e(label)}</th>" for _, label in PIVOTS)
    return "\n".join([
        '<section id="workbench"><h2>Workbench</h2>',
        f'<p class="muted">All {len(events)} records the case cites, across every log, in time order. Click any value '
        'to pivot to everything else it touched; click more to narrow. Tick records and export them for your notes.</p>',
        '<div class="filters"><span>Pivots: <span id="pivots" class="muted">none</span></span> '
        '<span class="muted"><span id="wb-shown"></span> shown</span> '
        '<button type="button" id="wb-clear">Clear pivots</button> <button type="button" id="wb-export">Export ticked as CSV</button></div>',
        f'<div class="wb-scroll"><table class="grid workbench"><thead><tr><th></th><th>Time</th><th>Log</th><th>Operation</th>{head}'
        '<th>Record</th></tr></thead><tbody>', *rows, '</tbody></table></div>', '</section>',
    ])


def _appendix(case: dict[str, Any]) -> str:
    rows = []
    for event_id, event in case["evidence"].items():
        prov = event["provenance"]
        details = json.dumps(event["details"], indent=2, ensure_ascii=False, sort_keys=True)
        rows.append(
            f'<tr id="ev-{e(event_id)}" data-text="{e(_haystack(event, details))}">'
            f'<td>{_time(event["timestamp"])}</td><td>{e(event["source"])}</td>'
            f'<td>{e(event["operation"])}</td><td>{e(event["user"])}</td><td>{e(event["ip"])}</td>'
            f'<td><code>{e(prov["file"])}</code> {e(prov["locator"])}<br><span class="muted">record {e(prov["record_id"])}'
            f'<br>sha256 {e(prov["record_sha256"][:16])}&hellip;</span></td>'
            f'<td><details><summary>fields</summary><pre>{e(details)}</pre></details></td></tr>'
        )
    low = [f for f in case["findings"] if f["severity"] in ("low", "info")]
    low_rows = "".join(f'<li>{_time(f["timestamp"])} {e(f["user"])}: {e(f["summary"])}</li>' for f in low)
    return "\n".join([
        '<section class="appendix" id="evidence"><h2>Appendix A: evidence records</h2>',
        '<p class="muted">Each record can be found again in the original export by file and line or index, '
        'and verified by its SHA-256.</p>',
        '<table class="grid evidence"><thead><tr><th>Time</th><th>Log</th><th>Operation</th><th>Account</th><th>IP</th>'
        '<th>Source record</th><th></th></tr></thead><tbody>', *rows, '</tbody></table>',
        f'<h3>Low severity observations</h3><ul>{low_rows or "<li>None.</li>"}</ul>',
        '</section>',
    ])


def _integrity(case: dict[str, Any]) -> str:
    files = "".join(
        f'<tr><td><code>{e(f["path"])}</code></td><td>{f["records"]:,}</td><td>{f["parsed"]:,}</td>'
        f'<td><code>{e(f["sha256"])}</code></td></tr>'
        for f in case["scope"]["files"]
    )
    checks = "".join(f'<li><code>{e(d["id"])}</code> {e(d["title"])}</li>' for d in case["detections"])
    tool = case["tool"]
    return "\n".join([
        '<section class="appendix" id="integrity"><h2>Appendix B: scope and integrity</h2>',
        '<table class="grid"><thead><tr><th>Input file</th><th>Records</th><th>Used</th><th>SHA-256</th></tr></thead>'
        f'<tbody>{files}</tbody></table>',
        f'<p>Produced by {e(tool["name"])} {e(tool["version"])}, detection pack <code>{e(tool["detection_pack"][:16])}</code>'
        + (f', with {len(tool["custom_checks"]["checks"])} custom check(s) from '
           f'{", ".join(e(f["path"]) for f in tool["custom_checks"]["files"])} (set <code>{e(tool["custom_checks"]["sha256"][:16])}</code>)'
           if tool.get("custom_checks") else "")
        + (f', with {len(tool["sigma"]["rules"])} Sigma rule(s) (set <code>{e(tool["sigma"]["sha256"][:16])}</code>'
           + (f'; {len(tool["sigma"]["refused"])} refused as not exactly supported' if tool["sigma"]["refused"] else "")
           + ')' if tool.get("sigma") else "")
        + '. '
        f'Case fingerprint <code>{e(case["case_sha256"])}</code>. Running the same version on the same files '
        'produces the same fingerprint.</p>',
        f'<details><summary>Checks that ran ({len(case["detections"])})</summary><ul>{checks}</ul></details>',
        '</section>',
    ])


def brand(label: str = "") -> str:
    """The logo and, after it, what this page is."""
    return f'<div class="brand">{MARK}<b>Case Zero</b>' + (f' <span>{e(label)}</span>' if label else "") + "</div>"


def _head(title: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; font-src data:; script-src 'unsafe-inline'">
<title>{e(title)}</title>
<style>
{FONT}
{TOKENS}:root[data-theme=dark] {{ {DARK} }}
html {{ scroll-padding-top:72px; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:var(--card); color:var(--text); font:400 15.5px/1.6 var(--sans); -webkit-font-smoothing:antialiased; }}
::selection {{ background:var(--ink); color:var(--card); }}
:focus-visible {{ outline:2px solid var(--focus); outline-offset:2px; border-radius:3px; }}
[hidden], .gone {{ display:none !important; }}
a {{ color:var(--accent); text-underline-offset:3px; text-decoration-thickness:1px; }}
b, strong {{ font-weight:600; color:var(--ink); }}
a.skip {{ position:absolute; left:8px; top:-60px; z-index:20; background:var(--card); color:var(--ink); padding:9px 14px; border:1px solid var(--ink); border-radius:7px; }}
a.skip:focus {{ top:8px; }}
@media (prefers-reduced-motion: reduce) {{ * {{ scroll-behavior:auto !important; transition:none !important; animation:none !important; }} }}
.brand {{ display:inline-flex; align-items:center; gap:8px; color:var(--ink); }} .brand .mark {{ width:22px; height:22px; flex:none; }}
.brand b {{ font-weight:640; font-size:16px; letter-spacing:-.02em; }} .brand span {{ font-size:14px; color:var(--muted); }}
input, select, button {{ font:inherit; color:var(--ink); }}

/* Sections list: a bar on small screens, a sidebar on wide ones */
nav.bar {{ position:sticky; top:0; z-index:10; display:flex; align-items:center; gap:14px; padding:9px 18px; background:var(--bg); border-bottom:1px solid var(--line); }}
nav.bar .brand {{ white-space:nowrap; }} nav.bar .links {{ display:flex; gap:2px; overflow-x:auto; flex:1; scrollbar-width:none; }}
nav.bar .links a {{ color:var(--muted); text-decoration:none; font-size:14px; line-height:1.35; padding:6px 9px; border-radius:6px; white-space:nowrap; }}
nav.bar .links a:hover {{ color:var(--ink); }} nav.bar .links a.on {{ color:var(--ink); background:var(--card); font-weight:560; box-shadow:0 0 0 1px var(--line); }}
nav.bar input {{ width:230px; max-width:40vw; padding:7px 11px; border:1px solid var(--edge); border-radius:7px; background:var(--card); font-size:14px; }}
nav.bar input::placeholder {{ color:var(--muted); }}
nav.bar button, .filters button, button.copy {{ border:1px solid var(--edge); background:var(--card); border-radius:7px; padding:5px 11px; cursor:pointer; font-size:14px; }}
nav.bar button:hover, .filters button:hover, button.copy:hover {{ border-color:var(--ink); }}
main {{ max-width:1080px; margin:0 auto; padding:36px 28px 96px; }}
@media (min-width:1160px) {{
  html {{ scroll-padding-top:28px; }}
  nav.bar {{ position:fixed; inset:0 auto 0 0; width:232px; flex-direction:column; align-items:stretch; gap:14px; padding:22px 14px 16px; border:0; border-right:1px solid var(--line); }}
  nav.bar .brand {{ padding:0 9px 4px; }} nav.bar input {{ width:100%; max-width:none; order:1; }} nav.bar .links {{ order:2; flex-direction:column; overflow:hidden auto; }} nav.bar .links a {{ overflow:hidden; text-overflow:ellipsis; flex:none; margin:1px; }}
  nav.bar button {{ order:3; align-self:flex-start; }}
  nav.bar + main {{ margin-left:max(232px, calc(50vw - 470px)); margin-right:auto; padding:52px 48px 120px; }}
}}
@media screen {{ nav.bar + main .top .brand {{ display:none; }} nav.bar + main h1 {{ margin-top:0; }} }}

h1, h2, h3 {{ color:var(--ink); overflow-wrap:anywhere; text-wrap:balance; }}
h1 {{ font-size:34px; font-weight:600; letter-spacing:-.035em; line-height:1.1; margin:16px 0 8px; }}
h2 {{ font-size:25px; font-weight:600; letter-spacing:-.03em; line-height:1.2; margin:0 0 14px; }}
h3 {{ font-size:16px; font-weight:600; letter-spacing:-.008em; line-height:1.4; margin:30px 0 8px; }}
section {{ padding:40px 0; border-top:1px solid var(--line); }}
.top {{ padding:0 0 26px; }} .top p {{ margin:0; }}
.muted {{ color:var(--muted); font-size:14px; }}
.vlabel {{ font-size:14px; color:var(--muted); }}
.vtext {{ font-size:clamp(34px, 5.2vw, 56px); font-weight:600; letter-spacing:-.045em; line-height:1.02; margin:4px 0 16px; text-wrap:balance; }}
.verdict > p {{ max-width:76ch; margin:0; }} .verdict {{ padding:30px 0 38px; }}
.v-red .vtext, .pill.v-red, .tile.v-red .n {{ color:var(--red); }} .v-orange .vtext, .pill.v-orange, .tile.v-orange .n {{ color:var(--orange); }}
.v-yellow .vtext, .pill.v-yellow, .tile.v-yellow .n {{ color:var(--yellow); }} .v-green .vtext, .pill.v-green, .tile.v-green .n {{ color:var(--green); }}
.conf {{ font-size:13px; color:var(--muted); margin-left:6px; border-bottom:1px dotted var(--muted); }}
.lead {{ font-size:19px; line-height:1.5; font-weight:560; color:var(--ink); max-width:62ch; }}
.pill {{ display:inline-block; font-size:13px; font-weight:580; letter-spacing:0; line-height:1.4; border:1px solid color-mix(in srgb, currentColor 38%, transparent); border-radius:5px; padding:1px 7px; margin-left:8px; vertical-align:middle; white-space:nowrap; }}
td .pill, li > .pill:first-child, p > .pill:first-child {{ margin-left:0; }}

/* The attack, drawn to scale: the whole log on top, the intruder's time in it enlarged below */
.scope {{ margin:34px 0 0; font-size:13px; line-height:1.35; color:var(--muted); }} .scope figcaption {{ font-size:15px; margin:0 0 16px; color:var(--text); }} .scope figcaption b {{ color:var(--red); }}
.scope svg {{ display:block; width:100%; overflow:visible; }} .scope path {{ fill:none; vector-effect:non-scaling-stroke; }} .scope .o {{ stroke:var(--muted); stroke-width:1.25; }} .scope .x {{ stroke:var(--red); stroke-width:1.5; }}
.scope .beam {{ fill:var(--red); opacity:.1; }} .scope .edge {{ stroke:var(--red); stroke-width:1; opacity:.5; }} .scope .ends {{ display:flex; justify-content:space-between; margin-bottom:6px; }}
.scope .lane {{ display:grid; grid-template-columns:150px minmax(0,1fr); align-items:center; }} .scope .lane > span {{ overflow:hidden; text-overflow:ellipsis; white-space:nowrap; padding-right:14px; color:var(--ink); }} .scope .body {{ margin-left:150px; }}
.zoom {{ position:relative; overflow:hidden; border:1px solid color-mix(in srgb, var(--red) 40%, transparent); border-radius:4px; background:color-mix(in srgb, var(--red) 5%, var(--card)); padding:10px 0 8px; }}
.zoom div {{ position:absolute; top:50px; padding-left:8px; border-left:1px solid color-mix(in srgb, var(--red) 50%, transparent); line-height:18px; white-space:nowrap; color:var(--text); }} .zoom time {{ color:var(--red); font-weight:580; margin-right:6px; font-variant-numeric:tabular-nums; }}

/* Start here */
.plain .big {{ font-size:29px; font-weight:600; letter-spacing:-.034em; line-height:1.15; color:var(--ink); margin:0 0 8px; max-width:26em; }}
.told {{ margin:0; padding:0; list-style:none; font-size:17px; color:var(--ink); }} .told li {{ padding:9px 0; border-top:1px solid var(--line); }} .told li:first-child {{ border:0; }} .told .evrow {{ display:inline; margin-left:8px; }}
.todo {{ list-style:none; counter-reset:todo; padding:0; margin:0; }}
.todo li {{ counter-increment:todo; position:relative; padding:16px 0 16px 42px; border-top:1px solid var(--line); }}
.todo li::before {{ content:counter(todo); position:absolute; left:0; top:16px; font-size:17px; font-weight:560; color:var(--muted); font-variant-numeric:tabular-nums; }}
.todo label {{ display:flex; gap:12px; align-items:flex-start; cursor:pointer; font-size:17px; }} .todo input, .fixes input {{ accent-color:var(--ink); }} .todo input {{ width:19px; height:19px; margin:4px 0 0; flex:none; }}
.todo .where, .todo .muted {{ margin:3px 0 0 31px; }} .todo li.done label span {{ text-decoration:line-through; opacity:.55; }} #ticked {{ margin-left:8px; font-weight:400; color:var(--muted); }}
.terms {{ margin-top:18px; }} .terms dt {{ font-weight:600; color:var(--ink); margin-top:10px; }} .terms dd {{ margin:0; max-width:70ch; }}
summary {{ cursor:pointer; font-weight:580; color:var(--ink); }}

/* Questions, steps, tables */
.qas {{ border-bottom:1px solid var(--line); }} .qa {{ display:grid; grid-template-columns:250px minmax(0,1fr); gap:4px 28px; padding:14px 0; border-top:1px solid var(--line); }} .q {{ font-weight:600; color:var(--ink); }} .a {{ min-width:0; overflow-wrap:anywhere; }}
.evrow {{ margin-top:6px; }} a.ev {{ font:12px/1.5 var(--mono); color:var(--text); background:var(--bg); border-radius:4px; padding:2px 6px; text-decoration:none; }} a.ev:hover {{ background:var(--ink); color:var(--card); }}
.story {{ list-style:none; padding:0; margin:0; }}
.story li {{ position:relative; display:grid; grid-template-columns:196px minmax(0,1fr); gap:6px 24px; padding:0 0 22px; }}
.story li::before {{ content:""; position:absolute; left:207px; top:5px; bottom:-5px; width:1.5px; background:var(--line); }} .story li:last-child::before {{ bottom:auto; height:16px; }}
.story li::after {{ content:""; position:absolute; left:207px; top:5px; width:1.5px; height:16px; background:var(--muted); }} .story li.sev-high::after {{ width:4px; left:206px; background:var(--red); }} .story li.sev-medium::after {{ width:4px; left:206px; background:var(--orange); }}
.story .what {{ padding-left:12px; min-width:0; overflow-wrap:anywhere; }} .story .what strong {{ font-size:16px; }}
.story .when {{ white-space:nowrap; font-size:14px; line-height:1.75; color:var(--muted); font-variant-numeric:tabular-nums; }} .story p {{ margin:3px 0 0; max-width:74ch; }}
.story .anchor {{ margin-left:6px; color:var(--edge); text-decoration:none; opacity:0; }} .story li:hover .anchor, .anchor:focus {{ opacity:1; color:var(--muted); }}
.story a.who {{ font-size:13px; color:var(--muted); margin-left:6px; }} .story li:target {{ background:var(--hit); }}
.phase, .sev {{ font-size:13px; color:var(--muted); }} .sev {{ margin-right:4px; }} .sev-high .sev {{ color:var(--red); }} .sev-medium .sev {{ color:var(--orange); }}
.filters {{ display:flex; flex-wrap:wrap; gap:10px 14px; align-items:center; margin:18px 0 26px; font-size:14px; color:var(--muted); }}
.filters select {{ max-width:240px; margin-left:4px; padding:5px 8px; border:1px solid var(--edge); border-radius:7px; background:var(--card); }} .filters .count {{ margin-left:auto; }}
table.grid {{ width:100%; border-collapse:collapse; font-size:14px; line-height:1.5; margin:10px 0 14px; }} table.narrow {{ max-width:640px; }}
table.grid th, table.grid td {{ text-align:left; border-bottom:1px solid var(--line); padding:9px 18px 9px 0; vertical-align:top; overflow-wrap:break-word; }}
table.grid th {{ color:var(--muted); font-weight:500; }} table.grid thead th {{ font-size:13px; padding-top:0; white-space:nowrap; }} table.exec-facts th {{ width:34%; }} table.exec-facts td {{ color:var(--ink); }}
tr.attacker td {{ background:var(--wash); }} tr.attacker td:first-child, tr.failed td:first-child {{ box-shadow:-10px 0 0 var(--wash); }} tr.attacker td:nth-child(2) {{ color:var(--red); font-weight:600; }} tr.failed td {{ background:var(--wash); }}
tr.unusual td:nth-child(2) {{ color:var(--orange); }} table.evidence tr:target td {{ background:var(--hit); }}
.wb-scroll {{ overflow:auto; max-height:70vh; border:1px solid var(--line); border-radius:8px; }} table.workbench {{ margin:0; }} table.workbench td, table.workbench th {{ white-space:nowrap; font-size:13px; padding-left:12px; }} table.workbench thead th {{ position:sticky; top:0; background:var(--bg); padding-top:9px; }}
button.pv {{ font-size:13px; border:0; background:var(--bg); border-radius:4px; padding:1px 7px; cursor:pointer; }} button.pv:hover {{ background:var(--ink); color:var(--card); }}
button.chip {{ font-size:13px; margin:0 4px; border-radius:5px; border:1px solid var(--ink); background:transparent; cursor:pointer; padding:1px 8px; }}
.fixes {{ padding-left:22px; }} .fixes li {{ margin:0 0 20px; }} .cmd {{ display:flex; gap:8px; align-items:flex-start; margin-top:8px; }}
.cmd code {{ flex:1; display:block; background:var(--bg); color:var(--ink); border-radius:7px; padding:10px 13px; font-size:12.5px; line-height:1.6; white-space:pre-wrap; word-break:break-all; }}
code {{ font-family:var(--mono); font-size:12.5px; }} pre {{ font-family:var(--mono); white-space:pre-wrap; word-break:break-all; font-size:12px; line-height:1.55; max-width:420px; }}
.limits li {{ margin-bottom:6px; }} details.hunt {{ border-top:1px solid var(--line); padding:12px 0; }}
.tiles {{ display:flex; gap:20px 56px; flex-wrap:wrap; }} .tile .n {{ font-size:48px; font-weight:580; letter-spacing:-.05em; line-height:1.05; }}
@media (max-width:1000px) {{ li, p, table.grid td {{ overflow-wrap:anywhere; }} }}
@media screen {{ table.evidence {{ display:block; overflow-x:auto; }} }} #integrity td, #integrity code {{ overflow-wrap:anywhere; }}
@media (max-width:760px) {{ main {{ padding:24px 18px 64px; }} .qa, .story li, .scope .lane {{ grid-template-columns:minmax(0,1fr); }} .scope .body {{ margin-left:0; }} .zoom {{ height:auto !important; padding-bottom:12px; }} .zoom div {{ position:static; border:0; white-space:normal; padding:2px 12px !important; }}
  .story li::before, .story li::after {{ left:0 !important; }} .story .when, .story .what {{ padding-left:16px; }} section {{ padding:30px 0; }} h1 {{ font-size:27px; }} .plain .big {{ font-size:25px; }}
  main table {{ display:block; overflow-x:auto; max-width:100%; }} details, .filters {{ min-width:0; }} .filters select {{ max-width:100%; }} code {{ overflow-wrap:anywhere; }} .cmd {{ flex-wrap:wrap; }} nav.bar {{ gap:8px; padding:8px 12px; }} nav.bar input {{ width:130px; }} nav.bar .links {{ visibility:hidden; }} }}
@media print {{ :root, :root[data-theme=dark], :root:not([data-theme=light]) {{ {LIGHT} }}
  nav.bar, .filters, .story .anchor, button.copy, details, #hunt, #workbench, a.skip {{ display:none !important; }} .gone {{ display:revert !important; }} nav.bar + main {{ margin:0; padding:0; max-width:none; }} nav.bar + main .top .brand {{ display:inline-flex; }} nav.bar + main h1 {{ margin-top:14px; }}
  body {{ font-size:11.5px; }} section {{ padding:16px 0; }} h2, h3 {{ break-after:avoid; }} .story li, .todo li, .qa, tr {{ break-inside:avoid; }} .exec {{ break-after:page; }} .appendix {{ break-before:page; }} a.ev {{ background:none; padding:0; }} * {{ print-color-adjust:exact; -webkit-print-color-adjust:exact; }} }}
</style></head><body>"""


def _script() -> str:
    return """<script>
(function () {
  var root = document.documentElement;
  try { var saved = localStorage.getItem('casezero-theme'); if (saved) root.dataset.theme = saved; } catch (e) {}
  var themeButton = document.getElementById('theme');
  if (themeButton) themeButton.addEventListener('click', function () {
    var dark = root.dataset.theme ? root.dataset.theme === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches;
    root.dataset.theme = dark ? 'light' : 'dark';
    try { localStorage.setItem('casezero-theme', root.dataset.theme); } catch (e) {}
  });

  var todo = document.querySelector('ol.todo');
  if (todo) {
    var boxes = Array.prototype.slice.call(todo.querySelectorAll('input'));
    var key = 'casezero-todo-' + todo.dataset.case;
    var done = [];
    try { done = JSON.parse(localStorage.getItem(key) || '[]'); } catch (e) {}
    var tick = function () {
      boxes.forEach(function (b) { b.closest('li').classList.toggle('done', b.checked); });
      var n = boxes.filter(function (b) { return b.checked; }).length;
      document.getElementById('ticked').textContent = n ? n + ' of ' + boxes.length + ' done' : '';
    };
    boxes.forEach(function (b) {
      b.checked = Array.isArray(done) && done.indexOf(b.dataset.step) >= 0;
      b.addEventListener('change', function () {
        tick();
        try { localStorage.setItem(key, JSON.stringify(boxes.filter(function (x) { return x.checked; }).map(function (x) { return x.dataset.step; }))); } catch (e) {}
      });
    });
    tick();
  }

  var steps = Array.prototype.slice.call(document.querySelectorAll('ol.timeline > li'));
  var rows = Array.prototype.slice.call(document.querySelectorAll('table.evidence tbody tr'));
  var selects = Array.prototype.slice.call(document.querySelectorAll('select[data-filter]'));
  var search = document.getElementById('q');
  var shown = document.getElementById('shown');
  var none = document.querySelector('#timeline .none');

  function apply() {
    var words = (search && search.value || '').toLowerCase().split(/\\s+/).filter(Boolean);
    var matches = function (el) { var text = el.dataset.text || ''; return words.every(function (w) { return text.indexOf(w) >= 0; }); };
    var count = 0;
    steps.forEach(function (step) {
      var ok = matches(step) && selects.every(function (sel) {
        if (!sel.value) return true;
        var have = (step.dataset[sel.dataset.filter] || '').split(' ');
        return sel.dataset.filter === 'account' ? step.dataset.account === sel.value : have.indexOf(sel.value) >= 0;
      });
      step.classList.toggle('gone', !ok);
      if (ok) count++;
    });
    rows.forEach(function (row) { row.classList.toggle('gone', !matches(row)); });
    if (shown) shown.textContent = count;
    if (none) none.hidden = count > 0 || !steps.length;
    var params = new URLSearchParams();
    if (search && search.value) params.set('q', search.value);
    selects.forEach(function (sel) { if (sel.value) params.set(sel.dataset.filter, sel.value); });
    var query = params.toString();
    if (history.replaceState) history.replaceState(null, '', (query ? '?' + query : location.pathname) + location.hash);
  }

  function clear() {
    if (search) search.value = '';
    selects.forEach(function (sel) { sel.value = ''; });
    apply();
  }

  function reveal() {
    var target = location.hash && document.getElementById(decodeURIComponent(location.hash.slice(1)));
    if (!target) return;
    if (target.classList.contains('gone')) clear();
    var details = target.querySelector('details');
    if (details) details.open = true;
    target.scrollIntoView({ block: 'center' });
  }

  var initial = new URLSearchParams(location.search);
  if (search && initial.get('q')) search.value = initial.get('q');
  selects.forEach(function (sel) { var v = initial.get(sel.dataset.filter); if (v) sel.value = v; });
  if (search) search.addEventListener('input', apply);
  selects.forEach(function (sel) { sel.addEventListener('change', apply); });
  var clearButton = document.getElementById('clear');
  if (clearButton) clearButton.addEventListener('click', clear);
  document.addEventListener('keydown', function (event) {
    if (event.key === '/' && document.activeElement !== search && search) { event.preventDefault(); search.focus(); }
    if (event.key === 'Escape' && document.activeElement === search) { clear(); search.blur(); }
  });
  window.addEventListener('hashchange', reveal);
  apply();
  reveal();

  var links = Array.prototype.slice.call(document.querySelectorAll('nav.bar .links a'));
  if ('IntersectionObserver' in window) {
    var observer = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (!entry.isIntersecting) return;
        links.forEach(function (a) { a.classList.toggle('on', a.getAttribute('href') === '#' + entry.target.id); });
      });
    }, { rootMargin: '-70px 0px -70% 0px' });
    links.forEach(function (a) { var s = document.getElementById(a.getAttribute('href').slice(1)); if (s) observer.observe(s); });
  }
})();
(function () {
  var table = document.querySelector('table.workbench');
  if (!table) return;
  var rows = Array.prototype.slice.call(table.querySelectorAll('tbody tr'));
  var pivots = [];
  var label = document.getElementById('pivots');
  var shown = document.getElementById('wb-shown');
  function render() {
    var count = 0;
    rows.forEach(function (row) {
      var ok = pivots.every(function (p) { return row.dataset[p.k] === p.v; });
      row.classList.toggle('gone', !ok);
      if (ok) count++;
    });
    shown.textContent = count;
    label.textContent = '';
    if (!pivots.length) { label.textContent = 'none'; return; }
    pivots.forEach(function (p, i) {
      var chip = document.createElement('button');
      chip.type = 'button';
      chip.className = 'chip';
      chip.textContent = p.k + ' = ' + p.v + ' \u00d7';
      chip.addEventListener('click', function () { pivots.splice(i, 1); render(); });
      label.appendChild(chip);
    });
  }
  table.addEventListener('click', function (event) {
    var button = event.target.closest('button.pv');
    if (!button) return;
    var k = button.dataset.k, v = button.dataset.v;
    if (!pivots.some(function (p) { return p.k === k && p.v === v; })) pivots.push({ k: k, v: v });
    render();
  });
  document.getElementById('wb-clear').addEventListener('click', function () { pivots = []; render(); });
  document.getElementById('wb-export').addEventListener('click', function () {
    var cols = ['time', 'source', 'op', 'account', 'ip', 'asn', 'session', 'app', 'host', 'message', 'id'];
    var quote = function (v) { v = String(v || ''); if (/^[=+@-]/.test(v)) v = "'" + v; return '"' + v.replace(/"/g, '""') + '"'; };
    var lines = [cols.join(',')];
    rows.forEach(function (row) {
      var box = row.querySelector('input[type=checkbox]');
      if (box && box.checked) lines.push(cols.map(function (c) { return quote(row.dataset[c]); }).join(','));
    });
    var blob = new Blob([lines.join('\\r\\n') + '\\r\\n'], { type: 'text/csv' });
    var a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'case-zero-selection.csv';
    document.body.appendChild(a);
    a.click();
    a.remove();
  });
  render();
})();
document.querySelectorAll('button.copy').forEach(function (button) {
  button.addEventListener('click', function () {
    var text = button.previousElementSibling.textContent;
    navigator.clipboard.writeText(text).then(function () {
      button.textContent = 'Copied';
      setTimeout(function () { button.textContent = 'Copy'; }, 1500);
    });
  });
});
</script>"""


VERIFY_TEXT = {
    "pass": ("Cleanup verified", "v-green"),
    "fail": ("Cleanup incomplete", "v-red"),
    "unknown": ("Cleanup not fully verifiable", "v-yellow"),
}
STATUS_PILL = {"pass": ("passed", "v-green"), "fail": ("failed", "v-red"), "unknown": ("unknown", "v-yellow")}


def render_verify(case: dict[str, Any], result: dict[str, Any]) -> str:
    """The remediation check as a one-page report."""
    domain = ", ".join(case["scope"]["tenant_domains"]) or "unknown tenant"
    title, css = VERIFY_TEXT[result["status"]]
    ev = result["evidence"]
    rows = "".join(
        f'<tr><td>{e(c["account"])}</td><td>{e(c["check"])}</td>'
        f'<td><span class="pill {STATUS_PILL[c["status"]][1]}">{STATUS_PILL[c["status"]][0]}</span></td>'
        f'<td>{e(c["detail"])}{_evidence_links(c["evidence"])}</td></tr>'
        for c in result["checks"]
    )
    records = "".join(
        f'<tr id="ev-{e(event_id)}"><td>{_time(r["timestamp"])}</td><td>{e(r["source"])}</td><td>{e(r["operation"])}</td>'
        f'<td>{e(r["user"])}</td><td>{e(r["ip"])}</td><td><code>{e(r["provenance"]["file"])}</code> {e(r["provenance"]["locator"])}</td></tr>'
        for event_id, r in result["records"].items()
    )
    counts = result["counts"]
    return "\n".join([
        _head(f"Case Zero cleanup check: {domain}"),
        '<main>',
        '<header class="top">' + brand("cleanup check"),
        f'<h1>{e(domain)}</h1>',
        f'<p class="muted">New logs from {_time(ev["first_event"])} to {_time(ev["last_event"])} &middot; {ev["events"]:,} events '
        f'&middot; checked against case <code>{e((result["case_sha256"] or "")[:16])}</code></p></header>',
        f'<section class="verdict {css}"><div class="vlabel">Result</div><div class="vtext">{e(title)}</div>',
        f'<p>{counts["pass"]} check(s) passed, {counts["fail"]} failed, {counts["unknown"]} could not be checked from these logs. '
        + ('Every failed check is something the attacker can still use.' if counts["fail"] else
           'Unknown checks need the missing log source, or a manual check.' if counts["unknown"] else
           'Every persistence item is gone, sessions were revoked, and the attacker has not been seen since.')
        + '</p></section>',
        '<section><h2>Checks</h2><table class="grid"><thead><tr><th>Account</th><th>Check</th><th>Result</th><th>Detail</th></tr>'
        f'</thead><tbody>{rows}</tbody></table></section>',
        '<section class="appendix"><h2>Evidence records</h2><table class="grid evidence"><thead><tr><th>Time</th><th>Log</th>'
        f'<th>Operation</th><th>Account</th><th>IP</th><th>Source record</th></tr></thead><tbody>{records or "<tr><td colspan=6>None.</td></tr>"}</tbody></table>',
        f'<p class="muted">Produced by case-zero {e(result["tool"]["version"])}. Check fingerprint <code>{e(result["verify_sha256"])}</code>.</p></section>',
        '</main>',
        _script(),
        '</body></html>',
    ])
