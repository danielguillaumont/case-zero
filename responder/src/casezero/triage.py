"""From findings to answers: per-account verdicts, storyline and next steps.

The verdict logic is deliberately simple and inspectable. Every answer lists
the event IDs it rests on, and anything the logs cannot show is said
explicitly instead of being left out.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from casezero import __version__
from casezero.baseline import Baseline
from casezero.allowlist import Allowlist, load as load_allowlist
from casezero.detections import (
    DETECTIONS, OAUTH_GRANTS, PACK_VERSION, PIVOT, SEVERITY_ORDER, Context, Finding, pivot, run_all,
)
from casezero.enrich import Enricher, IpDatabase, load_overrides
from casezero.coverage import measure, window_notes
from casezero.trust import assess as assess_trust
from casezero import exposure, mailflow, risk
from casezero.learn import Learner
from casezero.evidence import open_evidence
from casezero.posture import assess as assess_posture
from casezero.sessions import Thread, trace as trace_session
from casezero.ingest import IngestResult, ingest
from casezero.model import SIGNIN_SOURCES, Event, Source
from casezero.click import lures
from casezero.money import lookalikes, money_at_risk

VERDICTS = ("confirmed", "likely", "possible", "no_evidence")
VERDICT_TEXT = {
    "confirmed": "Compromised (confirmed)",
    "likely": "Likely compromised",
    "possible": "Possible compromise, needs review",
    "no_evidence": "No evidence of compromise in these logs",
}


def _verdict_text(verdict: str, trust: dict[str, Any]) -> str:
    """The headline verdict, with the state of the evidence when it changes how far the verdict can be trusted."""
    text = VERDICT_TEXT[verdict]
    if trust["level"] == "tampered":
        if verdict == "no_evidence":
            return "No evidence of compromise found, but the evidence was tampered with: absence proves nothing"
        return f"{text}, and the evidence was tampered with"
    if trust["level"] == "questionable" and verdict == "no_evidence":
        return f"{text}, but parts of the evidence are questionable"
    return text


POST_PHASES = {
    "execution", "persistence", "privilege_escalation", "defense_evasion", "credential_access", "lateral_movement",
    "collection", "command_and_control", "exfiltration", "impact",
}
REMEDIATION_OPERATIONS = {
    "reset password", "reset user password", "change user password", "update user password",
    "remove-inboxrule", "disable-inboxrule", "revoke-mgusersigninsession", "invalidate all refresh tokens for a user",
    "user started security info registration", "delete user",
}


def _iso(moment: datetime | None) -> str | None:
    return moment.isoformat().replace("+00:00", "Z") if moment else None


@dataclass
class TriageInput:
    evidence: Path
    ip_context: Path | None = None
    ip_db: Path | None = None
    tenant_domains: tuple[str, ...] = ()
    allowlist: Path | None = None
    intel: tuple[Path, ...] = ()
    checks: tuple[Path, ...] = ()  # folders or files of custom checks (TOML)
    sigma: tuple[Path, ...] = ()  # folders or files of Sigma rules (YAML)
    feed: Any = None  # an intel.Feed built in memory (watch mode), used with any --intel files


SCHEMA_VERSION = "1.7"
NOT_MAILBOXES = ("host:", "app:")  # accounts in a case that are machines or applications


def tenant_domains_from(events: list[Event]) -> set[str]:
    """Domains that own mailboxes in this tenant: the UPN domains of active users."""
    counts: Counter[str] = Counter()
    for event in events:
        if event.user and "@" in event.user and event.source is not Source.MESSAGE_TRACE:
            counts[event.user.rsplit("@", 1)[1]] += 1
    total = sum(counts.values())
    return {domain for domain, count in counts.items() if count >= max(5, total * 0.01)}


def run(params: TriageInput) -> dict[str, Any]:
    with open_evidence(params.evidence) as root:
        ingested = ingest(root)
    overrides = load_overrides(params.ip_context) if params.ip_context else None
    ip_db = IpDatabase.load(params.ip_db) if params.ip_db else None
    allowlist = load_allowlist(params.allowlist) if params.allowlist else None
    feed = params.feed
    if params.intel:
        from casezero.intel import load as load_intel

        loaded = load_intel(list(params.intel))
        if feed is not None:
            for kind, values in feed.entries.items():
                for value, entry in values.items():
                    loaded.entries[kind].setdefault(value, entry)
            loaded.files.append("portfolio")
        feed = loaded
    custom = None
    if params.checks:
        from casezero.checks import load as load_checks

        custom = load_checks(list(params.checks))
    sigma = None
    if params.sigma:
        from casezero.sigma import SigmaSet, load_rules

        rules, refused = load_rules(list(params.sigma))
        sigma = SigmaSet(rules, refused, Path(ingested.root))
    return analyze(ingested, overrides=overrides, ip_db=ip_db, extra_domains=set(params.tenant_domains), allowlist=allowlist,
                   intel=feed, checks=custom, sigma=sigma)


def analyze(
    ingested: IngestResult,
    overrides: dict[str, dict[str, Any]] | None = None,
    ip_db: IpDatabase | None = None,
    extra_domains: set[str] | None = None,
    allowlist: Allowlist | None = None,
    intel: Any = None,
    checks: Any = None,
    sigma: Any = None,
) -> dict[str, Any]:
    events = ingested.events
    enricher = Enricher(events, overrides=overrides, ip_db=ip_db)
    baseline = Baseline(events, enricher)
    domains = tenant_domains_from(events) | (extra_domains or set())
    raw_findings, skipped = run_all(events, baseline, domains)
    custom_detections = (checks.detections() if checks is not None else []) + (sigma.detections() if sigma is not None else [])
    if custom_detections:
        from casezero.detections import run_extra

        more, more_skipped = run_extra(custom_detections, events, baseline, domains)
        raw_findings = sorted(raw_findings + more, key=lambda f: (f.timestamp, -SEVERITY_ORDER[f.severity], f.detection))
        skipped = skipped + more_skipped
    by_id = {event.event_id: event for event in events}
    findings: list[Finding] = []
    suppressed: list[dict[str, Any]] = []

    def keep(batch: list[Finding]) -> list[Finding]:
        kept = []
        for finding in batch:
            rule = allowlist.match(finding, by_id, enricher) if allowlist else None
            if rule is None:
                kept.append(finding)
            else:
                suppressed.append({**finding.to_json(), "suppressed_by": rule.id, "reason": rule.reason})
        return kept

    findings = keep(raw_findings)
    extra_detections = list(custom_detections)
    if intel is not None:
        from casezero.intel import INTEL

        extra_detections.append(INTEL)
    if intel is not None and len(intel):
        from casezero.intel import match as match_intel

        known = match_intel(Context(events=events, baseline=baseline, tenant_domains={d.lower() for d in domains}), intel)
        findings = sorted(findings + keep(known), key=lambda f: (f.timestamp, -SEVERITY_ORDER[f.severity], f.detection))
    log_end = events[-1].timestamp if events else None

    def build_accounts() -> list[dict[str, Any]]:
        built = [_account(user, user_findings, events, by_id, baseline, log_end)
                 for user, user_findings in _by_user(findings).items()]
        built.sort(key=lambda a: (VERDICTS.index(a["verdict"]), a["user"] or ""))
        return built

    accounts = build_accounts()
    # Blast radius: pivot on what the attacker used against confirmed accounts,
    # until no new account joins (bounded: each round needs a new compromised account).
    ctx = Context(events=events, baseline=baseline, tenant_domains={d.lower() for d in domains})
    for _ in range(5):
        ips, apps = _indicators(accounts, findings)
        compromised = {a["user"] for a in accounts if a["verdict"] == "confirmed" and a["user"]}
        seen = {(f.user, f.ips[0] if f.ips else f.facts.get("app_id")) for f in findings if f.detection == PIVOT.id}
        new = [f for f in keep(pivot(ctx, ips, apps, compromised))
               if (f.user, f.ips[0] if f.ips else f.facts.get("app_id")) not in seen]
        if not new:
            break
        findings = sorted(findings + new, key=lambda f: (f.timestamp, -SEVERITY_ORDER[f.severity], f.detection))
        accounts = build_accounts()
    ips, apps = _indicators(accounts, findings)
    blast = _blast_radius(accounts, events, ips, apps)
    sends = [by_id[i] for i in blast.pop("send_ids")]
    verdicts = {a["user"]: a["verdict"] for a in accounts}
    traced = mailflow.match(sends, events, {d.lower() for d in domains})
    notify = {
        "trace_present": any(e.source is Source.MESSAGE_TRACE for e in events),
        "messages": traced,
        "people": mailflow.notify_list(traced, verdicts),
    }
    _add_phished(blast, notify["people"], verdicts)

    # Learned from this tenant's own logs: they order and explain, and never change a finding or a verdict.
    learner = Learner(events, enricher)
    confidence = risk.score(findings, baseline, enricher, learner, by_id)
    serious_cited = {i for f in findings if SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER["medium"] for i in f.evidence}
    leads = learner.leads(serious_cited, {a["user"] for a in accounts if a["verdict"] != "no_evidence"})

    overall = accounts[0]["verdict"] if accounts else "no_evidence"
    summary = ingested.summary()
    cited = {event_id for f in findings for event_id in f.evidence}
    cited.update(event_id for s in suppressed for event_id in s["evidence"])
    for account in accounts:
        for answer in account["answers"].values():
            cited.update(answer.get("evidence", []))
    for linked in blast["accounts"]:
        cited.update(linked["evidence"])
    for lead in leads:
        cited.update(lead["evidence"])
    for message in traced:
        cited.add(message["event_id"])
        cited.update(message["trace_evidence"])
    money = money_at_risk(traced, lookalikes(events, domains), domains)
    clicks = lures(findings, events, {d.lower() for d in domains})
    for entry in clicks:
        cited.update(entry["evidence"])
    for row in money["counterparties"]:
        cited.update(row["evidence"])
    for entry in money["lookalikes"]:
        cited.update(entry["evidence"])
    coverage = measure(events, skipped)
    trust = assess_trust(events, findings, window_notes(coverage, accounts))
    case = {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "case-zero", "version": __version__, "detection_pack": PACK_VERSION,
                 **({"custom_checks": checks.summary()} if checks is not None else {}),
                 **({"sigma": sigma.summary()} if sigma is not None else {})},
        "scope": {
            "evidence_root": Path(ingested.root).name,
            "first_event": summary["first_event"],
            "last_event": summary["last_event"],
            "events": summary["events"],
            "by_source": summary["by_source"],
            "users": summary["users"],
            "tenant_domains": sorted(domains),
            "files": [
                {"path": f.path, "sha256": f.sha256, "bytes": f.bytes, "records": f.records, "parsed": f.parsed,
                 "duplicates": f.duplicates, "unrecognized": f.unrecognized, "rejected": f.rejected,
                 "skipped": f.skipped_reason, **({"role": f.role} if f.role != "logs" else {})}
                for f in ingested.files
            ],
        },
        "verdict": overall,
        "verdict_text": _verdict_text(overall, trust),
        "accounts": accounts,
        "findings": [{**f.to_json(), "confidence": c} for f, c in zip(findings, confidence)],
        "leads": leads,
        "suppressed": suppressed,
        "blast_radius": blast,
        "notify": notify,
        "money": money,
        "intel": {"files": intel.files, "indicators": len(intel)} if intel is not None else None,
        "clicks": clicks,
        "allowlist": allowlist.summary() if allowlist else None,
        "coverage": coverage,
        "cannot_determine": window_notes(coverage, accounts) + _limitations(ingested, events, skipped, findings, enricher),
        "trust": trust,
        "posture": assess_posture([f.to_json() for f in findings], ingested.configuration, summary["platforms"]),
        "detections": [
            {"id": d.id, "title": d.title, "phase": d.phase, "needs": [s.value for s in d.needs], "description": d.description}
            for d in [*DETECTIONS, PIVOT, *extra_detections]
        ],
        "skipped_detections": skipped,
        "evidence": {event_id: by_id[event_id].to_json() for event_id in sorted(cited) if event_id in by_id},
        "baselines": {a["user"]: baseline.profile(a["user"]) for a in accounts if a["user"] and not a["user"].startswith(NOT_MAILBOXES)},
        "ip_context": {
            ip: vars_of(enricher.info(ip))
            for ip in sorted({ip for f in findings for ip in f.ips} | {ip for a in accounts for ip in a["attacker_ips"]})
        },
    }
    case["case_sha256"] = hashlib.sha256(
        json.dumps(case, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    ).hexdigest()
    return case


def _indicators(accounts: list[dict[str, Any]], findings: list[Finding]) -> tuple[dict[str, str], dict[str, str]]:
    """Attacker IPs and OAuth app IDs from confirmed accounts, each mapped to the account it was first seen on.

    On a confirmed account, every IP behind a medium or high finding is attributed to the attacker.
    """
    ips: dict[str, str] = {}
    apps: dict[str, str] = {}
    confirmed = sorted((a for a in accounts if a["verdict"] == "confirmed" and a["user"] and not a["user"].startswith("host:")),
                       key=lambda a: (a["first_attacker_activity"] or "", a["user"]))
    for account in confirmed:
        user = account["user"]
        for f in sorted((f for f in findings if f.user == user), key=lambda f: f.timestamp):
            if SEVERITY_ORDER[f.severity] < SEVERITY_ORDER["medium"]:
                continue
            for ip in f.ips:
                ips.setdefault(ip, user)
            if f.detection in OAUTH_GRANTS and f.facts.get("app_id"):
                apps.setdefault(str(f.facts["app_id"]).lower(), user)
    return ips, apps


def _blast_radius(accounts, events: list[Event], ips: dict[str, str], apps: dict[str, str]) -> dict[str, Any]:
    verdicts = {a["user"]: a["verdict"] for a in accounts}
    origin = {u for u in ips.values()} | {u for u in apps.values()}
    linked: dict[str, dict[str, Any]] = {}
    sent: dict[str, list[str]] = {}
    for event in events:
        if not event.user or event.user.startswith("host:"):
            continue
        hit = event.ip in ips or str(event.details.get("app_id") or "").lower() in apps
        if not hit:
            continue
        if event.user in origin and event.operation in ("Send", "SendAs", "SendOnBehalf"):
            sent.setdefault(event.user, []).append(event.event_id)
        if event.user in origin:
            continue
        entry = linked.setdefault(event.user, {
            "user": event.user, "verdict": verdicts.get(event.user, "no_evidence"), "successful_signins": 0,
            "failed_signins": 0, "other_operations": 0, "indicators": set(), "linked_to": set(),
            "first_seen": None, "evidence": [],
        })
        if event.source in SIGNIN_SOURCES and event.operation == "SignIn":
            entry["successful_signins" if event.success else "failed_signins"] += 1
        else:
            entry["other_operations"] += 1
        indicator = event.ip if event.ip in ips else str(event.details.get("app_id")).lower()
        entry["indicators"].add(indicator)
        entry["linked_to"].add(ips.get(indicator) or apps.get(indicator))
        entry["first_seen"] = entry["first_seen"] or _iso(event.timestamp)
        if len(entry["evidence"]) < 20:
            entry["evidence"].append(event.event_id)
    rows = []
    for entry in linked.values():
        entry["relation"] = ("compromised" if entry["verdict"] in ("confirmed", "likely") else
                             "targeted" if not entry["successful_signins"] and not entry["other_operations"] else "exposed")
        entry["indicators"] = sorted(entry["indicators"])
        entry["linked_to"] = sorted(u for u in entry["linked_to"] if u)
        rows.append(entry)
    rows.sort(key=lambda r: (["compromised", "exposed", "targeted"].index(r["relation"]), r["user"]))
    return {
        "indicators": {"ips": sorted(ips), "oauth_app_ids": sorted(apps)},
        "origin_accounts": sorted(origin),
        "accounts": rows,
        "messages_sent": [{"user": u, "count": len(ids), "evidence": ids[:20]} for u, ids in sorted(sent.items())],
        "send_ids": [i for _, ids in sorted(sent.items()) for i in ids],
    }


def _add_phished(blast: dict[str, Any], people: list[dict[str, Any]], verdicts: dict[str, str]) -> None:
    """Colleagues who received the attacker's mail join the blast radius, unless already in it."""
    present = {row["user"] for row in blast["accounts"]} | set(blast["origin_accounts"])
    for person in people:
        if not person["internal"] or person["address"] in present:
            continue
        blast["accounts"].append({
            "user": person["address"], "verdict": verdicts.get(person["address"], "no_evidence"),
            "successful_signins": 0, "failed_signins": 0, "other_operations": 0, "indicators": [],
            "linked_to": sorted(person["senders"]), "first_seen": person["first"], "evidence": person["evidence"][:20],
            "relation": "phished",
        })
    order = ["compromised", "exposed", "phished", "targeted"]
    blast["accounts"].sort(key=lambda r: (order.index(r["relation"]), r["user"]))


def vars_of(info) -> dict[str, Any] | None:
    if info is None:
        return None
    return {name: getattr(info, name) for name in info.__slots__} | {"label": info.label()}


def _by_user(findings: list[Finding]) -> dict[str | None, list[Finding]]:
    grouped: dict[str | None, list[Finding]] = defaultdict(list)
    for finding in findings:
        grouped[finding.user].append(finding)
    return grouped


def _account(
    user: str | None,
    findings: list[Finding],
    events: list[Event],
    by_id: dict[str, Event],
    baseline: Baseline,
    log_end: datetime | None,
) -> dict[str, Any]:
    serious = [f for f in findings if SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER["medium"]]
    high = [f for f in findings if f.severity == "high"]
    high_initial = [f for f in high if f.phase == "initial_access"]
    high_post = [f for f in high if f.phase in POST_PHASES]
    distinct_high = {(f.detection, f.title) for f in high}
    # Same-source chain: a serious post-access action came from an address the
    # user never uses, and a sign-in from that same address was already flagged.
    # Residential proxies keep the sign-in itself below high, so the chain is
    # what ties the access to the action.
    initial_ips = {ip for f in findings if f.phase == "initial_access" for ip in f.ips}
    # Familiar is judged at the time of the action: an attacker who comes back the next day from the same
    # address doesn't make it routine. An address the user relies on for four or more days still counts.
    chained = any(ip in initial_ips and not (baseline.familiar_source(user, ip, f.timestamp) or baseline.routine(user, ip))
                  for f in high_post for ip in f.ips)

    # Two different serious actions from one address the user has never used, such as adding themselves as an
    # app's owner and then a credential to it. A careful attacker can hide the sign-in, not what they do with it.
    unfamiliar = defaultdict(set)
    for f in high_post:
        for event_id in f.evidence:
            event = by_id.get(event_id)
            if (event is not None and event.ip and event.ip in f.ips
                    and not (baseline.familiar_source(user, event.ip, event.timestamp) or baseline.routine(user, event.ip))):
                unfamiliar[event.ip].add(event.operation)
    repeated = any(len(operations) >= 2 for operations in unfamiliar.values())

    if high_post and (high_initial or len(distinct_high) >= 2 or chained or repeated):
        verdict = "confirmed"
    elif high:
        verdict = "likely"
    elif serious:
        verdict = "possible"
    else:
        verdict = "no_evidence"

    attacker_ips = sorted({ip for f in high for ip in f.ips})
    user_events = [e for e in events if e.user == user]
    thread = Thread(user_events, attacker_ips, baseline)
    attributed = [e for e in user_events if (e.ip and e.ip in attacker_ips) or thread.owns(e)]
    cited = {event_id for f in serious for event_id in f.evidence}
    attributed_ids = {e.event_id for e in attributed} | cited
    # The user's own browsing (the click) is evidence of how it started, not attacker activity.
    activity = sorted((by_id[i] for i in attributed_ids if i in by_id and by_id[i].source is not Source.WEB),
                      key=lambda e: e.timestamp)

    if user and user.startswith("host:"):
        return _host_account(user, verdict, findings, serious, high, by_id, log_end)
    if user and user.startswith("app:"):
        return _app_account(user, verdict, findings, serious, high, by_id, log_end)

    answers = {
        "compromised": {
            "answer": VERDICT_TEXT[verdict],
            "evidence": sorted({i for f in (high or serious) for i in f.evidence[:5]}),
        },
        "first_access": _first_access(user_events, attacker_ips, high_initial, findings),
        "mfa_bypass": _mfa_bypass(findings),
        "persistence": _persistence(findings),
        "touched": _touched(activity, findings),
        "read": exposure.analyze(activity),
        "still_active": _still_active(user, activity, user_events, events, log_end, verdict),
    }
    storyline = [
        {"timestamp": _iso(f.timestamp), "phase": f.phase, "severity": f.severity, "title": f.title,
         "summary": f.summary, "evidence": f.evidence[:25], "detection": f.detection}
        for f in sorted(findings, key=lambda f: f.timestamp)
        if SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER["low"]
    ]
    return {
        "user": user,
        "verdict": verdict,
        "verdict_text": VERDICT_TEXT[verdict],
        "attacker_ips": attacker_ips,
        "first_attacker_activity": _iso(activity[0].timestamp) if activity else None,
        "last_attacker_activity": _iso(activity[-1].timestamp) if activity else None,
        "answers": answers,
        "storyline": storyline,
        "session": trace_session(user, thread, activity) if user and verdict in ("confirmed", "likely") else None,
        "remediation": (_google_remediation(user, findings, attacker_ips) if _is_google(user_events)
                        else _remediation(user, findings, attacker_ips)) if verdict != "no_evidence" else [],
        "finding_counts": dict(Counter(f.severity for f in findings)),
    }


def _host_account(host, verdict, findings, serious, high, by_id, log_end) -> dict[str, Any]:
    """Endpoint hosts get the same shape of answers, phrased for a machine."""
    ordered = sorted(serious or findings, key=lambda f: f.timestamp)
    persistence = [f for f in serious if f.phase in ("persistence", "privilege_escalation")]
    tactics = sorted({f.phase for f in serious})
    users = sorted({u for f in serious for u in f.facts.get("users", [])})
    last = max((f.timestamp for f in serious), default=None)
    first = ordered[0] if ordered else None
    answers = {
        "compromised": {"answer": VERDICT_TEXT[verdict].replace("account", "host"),
                        "evidence": sorted({i for f in (high or serious) for i in f.evidence[:3]})},
        "first_access": {"answer": f"{_iso(first.timestamp)}: {first.summary}" if first else "No alert of medium or higher.",
                         "timestamp": _iso(first.timestamp) if first else None, "evidence": first.evidence[:3] if first else []},
        "mfa_bypass": {"answer": ("Accounts named in the alerts: " + ", ".join(users[:8]) + ". Treat their passwords as stolen.")
                                 if users else "No account names recorded in the alerts.", "evidence": []},
        "persistence": {"answer": "; ".join(f"{f.title}: {f.summary}" for f in persistence) or "None found in these alerts.",
                        "items": [{"detection": f.detection, "summary": f.summary, "timestamp": _iso(f.timestamp),
                                   "facts": f.facts, "evidence": f.evidence[:10]} for f in persistence],
                        "evidence": [i for f in persistence for i in f.evidence[:5]]},
        "touched": {"answer": "Attack stages seen: " + (", ".join(t.replace("_", " ") for t in tactics) or "none") + ".",
                    "evidence": []},
        "still_active": {"answer": (f"Last alert at {_iso(last)}. Isolate the host until it is reimaged or cleared."
                                    if last else "Not applicable."), "evidence": []},
    }
    remediation = [
        {"step": "Isolate the host from the network", "why": "Stops lateral movement and command and control.",
         "command": f"# EDR console: isolate {host.removeprefix('host:')}"},
        {"step": "Reset passwords for accounts used on the host", "why": "Credential theft is the usual next step.",
         "command": "# " + (", ".join(users[:10]) or "review 4624 logons on the host")},
        {"step": "Preserve a triage collection before reimaging", "why": "Insurers and IR firms will ask for it.",
         "command": "# KAPE !SANS_Triage or Velociraptor Windows.KapeFiles.Targets"},
    ] if verdict != "no_evidence" else []
    return {
        "user": host, "verdict": verdict, "verdict_text": VERDICT_TEXT[verdict], "attacker_ips": sorted({ip for f in high for ip in f.ips}),
        "first_attacker_activity": _iso(first.timestamp) if first else None, "last_attacker_activity": _iso(last),
        "answers": answers,
        "storyline": [{"timestamp": _iso(f.timestamp), "phase": f.phase, "severity": f.severity, "title": f.title,
                       "summary": f.summary, "evidence": f.evidence[:25], "detection": f.detection}
                      # Hosts are noisy: routine low alerts stay in the appendix, not the story.
                      for f in sorted(findings, key=lambda f: f.timestamp) if SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER["medium"]],
        "remediation": remediation, "finding_counts": dict(Counter(f.severity for f in findings)),
    }


def _app_account(name, verdict, findings, serious, high, by_id, log_end) -> dict[str, Any]:
    """An application signing in as itself: no user, no MFA, and nothing a password reset would fix."""
    app = name.removeprefix("app:")
    ordered = sorted(serious or findings, key=lambda f: f.timestamp)
    signin = next((f for f in ordered if f.detection == "app.signin_new_network"), None)
    sweep = next((f for f in ordered if f.detection == "app.mailbox_sweep"), None)
    app_id = signin.facts.get("app_id") if signin else None
    boxes = sweep.facts["mailboxes"] if sweep else []
    last = max((by_id[i].timestamp for f in serious for i in f.evidence if i in by_id), default=None)
    first = ordered[0] if ordered else None
    answers = {
        "compromised": {"answer": VERDICT_TEXT[verdict] + ". This is an application, not a person.",
                        "evidence": sorted({i for f in (high or serious) for i in f.evidence[:5]})},
        "first_access": {"answer": f"{_iso(first.timestamp)}: {first.summary}" if first else "Not identified.",
                         "timestamp": _iso(first.timestamp) if first else None, "evidence": first.evidence[:5] if first else []},
        "mfa_bypass": {"answer": "Not needed. The application signs in with its own secret or certificate, and MFA never "
                                 "applies to it.", "evidence": signin.evidence[:5] if signin else []},
        "persistence": {"answer": "The secret itself. It works from anywhere until it is removed.", "items": [], "evidence": []},
        "touched": {"answer": (f"Mail in {len(boxes)} mailboxes: {', '.join(boxes[:10])}." if boxes else
                               "These logs don't show what it opened. Microsoft Graph activity logs would."),
                    "mail_reads": sweep.facts["calls"] if sweep else 0, "emails_sent": 0, "file_operations": 0,
                    "evidence": sweep.evidence[:20] if sweep else []},
        "read": {"answer": f"{sweep.facts['calls']} Graph call(s) that read mail." if sweep else "Unknown from these logs.",
                 "messages": [], "folders_synced": [], "evidence": sweep.evidence[:20] if sweep else []},
        "still_active": {"answer": f"Assume yes. Last seen {_iso(last)}. Nothing ends this access except removing the secret."
                         if last else "Not applicable.", "evidence": []},
    }
    find = f"Get-MgApplication -Filter \"appId eq '{app_id}'\"" if app_id else f"Get-MgApplication -Search '\"displayName:{app}\"' -ConsistencyLevel eventual"
    remediation = [
        {"step": "Remove the application's current secrets and certificates", "why": "Whoever holds them can sign in as the application.",
         "command": f"{find} | ForEach-Object {{ $_.PasswordCredentials; $_.KeyCredentials }}  # then Remove-MgApplicationPassword for each, and issue a new one to the real owner"},
        {"step": "Ask the vendor or owner where the secret was kept", "why": "It leaked from somewhere: a repository, a laptop or the vendor.",
         "command": f"# Owner of '{app}': check repositories, build systems and shared documents for the secret"},
        {"step": "Limit where the application can sign in from", "why": "Conditional Access for workload identities can allow only its real addresses.",
         "command": "# Entra admin center > Protection > Conditional Access > New policy > Workload identities"},
        {"step": "Cut its permissions to what it needs", "why": "An app that reads every mailbox exposes every mailbox.",
         "command": "# Exchange Online: New-ManagementRoleAssignment with RBAC for Applications limits an app to named mailboxes"},
    ] if verdict != "no_evidence" else []
    return {
        "user": name, "verdict": verdict, "verdict_text": VERDICT_TEXT[verdict], "attacker_ips": sorted({ip for f in high for ip in f.ips}),
        "first_attacker_activity": _iso(first.timestamp) if first else None, "last_attacker_activity": _iso(last),
        "answers": answers, "session": None,
        "storyline": [{"timestamp": _iso(f.timestamp), "phase": f.phase, "severity": f.severity, "title": f.title,
                       "summary": f.summary, "evidence": f.evidence[:25], "detection": f.detection} for f in ordered],
        "remediation": remediation, "finding_counts": dict(Counter(f.severity for f in findings)),
    }


def _first_access(user_events, attacker_ips, high_initial, findings) -> dict[str, Any]:
    answer = _first_access_core(user_events, attacker_ips, [f for f in high_initial if f.detection != "web.phishing_click"],
                                findings)
    click = next((f for f in high_initial if f.detection == "web.phishing_click"), None)
    if click:
        answer = {**answer,
                  "answer": f"It started with a visit to {click.facts.get('host')} at {_iso(click.timestamp)}, "
                            f"{click.facts.get('minutes_before_signin')} minutes before the attacker signed in. First attacker "
                            "access: " + answer["answer"],
                  "evidence": click.evidence[:3] + answer.get("evidence", [])}
    return answer


def _first_access_core(user_events, attacker_ips, high_initial, findings) -> dict[str, Any]:
    signins = [e for e in user_events if e.source in SIGNIN_SOURCES and e.operation == "SignIn" and e.success and e.ip in attacker_ips]
    if signins:
        first = signins[0]
        return {
            "answer": f"{_iso(first.timestamp)} from {first.ip} ({first.application or 'unknown app'}"
                      + (f", user agent '{first.user_agent}')" if first.user_agent else ")"),
            "timestamp": _iso(first.timestamp),
            "evidence": [first.event_id],
        }
    consent = [f for f in findings if f.detection in OAUTH_GRANTS]
    if consent:
        return {
            "answer": f"No attacker sign-in. Access came through the app consent at {_iso(consent[0].timestamp)}, "
                      "which lets the app read mail with its own token.",
            "timestamp": _iso(consent[0].timestamp),
            "evidence": consent[0].evidence,
        }
    if high_initial:
        return {"answer": f"{_iso(high_initial[0].timestamp)}: {high_initial[0].summary}",
                "timestamp": _iso(high_initial[0].timestamp), "evidence": high_initial[0].evidence[:5]}
    return {"answer": "No attacker sign-in identified in these logs.", "evidence": []}


def _mfa_bypass(findings) -> dict[str, Any]:
    ids = {f.detection: f for f in findings if f.severity in ("high", "medium")}
    if "okta.push_fatigue" in ids:
        f = ids["okta.push_fatigue"]
        return {"answer": f"Okta push fatigue: the user approved an Okta Verify push after {f.facts['failed_prompts']} "
                          "denied or failed prompts. Okta is the identity provider, so Entra only saw the finished "
                          "federated sign-in.", "evidence": f.evidence}
    if "signin.mfa_fatigue" in ids:
        f = ids["signin.mfa_fatigue"]
        return {"answer": f"MFA fatigue: the user approved a push after {f.facts['failed_prompts']} failed prompts.",
                "evidence": f.evidence}
    if "signin.device_code_phish" in ids:
        return {"answer": "Device code phishing: the user entered the attacker's code and completed MFA themselves, "
                          "so the attacker holds a valid token and refresh token. Block the device code flow with "
                          "Conditional Access unless you need it.", "evidence": ids["signin.device_code_phish"].evidence[:5]}
    if "signin.first_party_tool_abuse" in ids and ids["signin.first_party_tool_abuse"].severity == "high":
        f = ids["signin.first_party_tool_abuse"]
        return {"answer": f"ConsentFix: the user signed in to {f.facts.get('app')} and completed MFA themselves, then "
                          "pasted the resulting link into the attacker's page. Microsoft's own apps show no consent "
                          "prompt, so the attacker redeemed the code for a token and a refresh token.",
                "evidence": f.evidence[:5]}
    if "identity.helpdesk_reset_takeover" in ids:
        f = ids["identity.helpdesk_reset_takeover"]
        return {"answer": f"Help desk social engineering: {f.facts.get('admin') or 'an administrator'} ran "
                          f"'{f.facts.get('operations')}' for a caller posing as the user, so the attacker set their "
                          "own password and MFA.", "evidence": f.evidence[:5]}
    spray = ids.get("signin.spray_success")
    if spray:
        return {"answer": "Password spray: the guessed password was enough because this sign-in required "
                          + ("only a single factor." if spray.facts.get("single_factor") else "no MFA challenge that the logs show."),
                "evidence": spray.evidence[-3:]}
    scripted = ids.get("signin.scripted_client")
    if scripted and scripted.facts.get("token_replay"):
        return {"answer": "Adversary-in-the-middle phishing: MFA was satisfied by a stolen session token, "
                          "so a password reset alone will not remove the attacker.", "evidence": scripted.evidence[:5]}
    moved = ids.get("signin.session_moved")
    if moved:
        return {"answer": "Stolen session cookie: the attacker used the session the user had already signed in to, so no password "
                          "or MFA prompt was needed. Malware on the user's computer is the usual cause: check that computer "
                          "before signing in on it again.", "evidence": moved.evidence[:5]}
    hosted = ids.get("signin.unfamiliar_infrastructure")
    if hosted and hosted.facts.get("token_replay"):
        return {"answer": "Stolen session: MFA was already satisfied when the attacker first appeared, which points to a phishing "
                          "page that relayed the sign-in. A password reset alone will not remove the attacker.",
                "evidence": hosted.evidence[:5]}
    if "signin.legacy_auth" in ids:
        return {"answer": "Legacy authentication, which does not enforce MFA.", "evidence": ids["signin.legacy_auth"].evidence[:5]}
    grant = next((ids[d] for d in OAUTH_GRANTS if d in ids), None)
    if grant:
        return {"answer": "Not needed: the user granted an app delegated access, so the app reads mail without MFA.",
                "evidence": grant.evidence}
    if any(f.phase == "initial_access" and f.severity == "high" for f in findings):
        return {"answer": "Cannot tell from these logs how MFA was satisfied. Check the sign-in's authentication details in Entra.",
                "evidence": []}
    return {"answer": "Not applicable: no attacker sign-in identified.", "evidence": []}


def _persistence(findings) -> dict[str, Any]:
    items = [f for f in findings if f.phase == "persistence" and f.severity in ("high", "medium")]
    if not items:
        return {"answer": "None found in these logs.", "items": [], "evidence": []}
    return {
        "answer": "; ".join(f"{f.title}: {f.summary}" for f in items),
        "items": [{"detection": f.detection, "summary": f.summary, "timestamp": _iso(f.timestamp), "facts": f.facts,
                   "evidence": f.evidence} for f in items],
        "evidence": [i for f in items for i in f.evidence],
    }


def _touched(activity: list[Event], findings) -> dict[str, Any]:
    counts = Counter(e.operation for e in activity if e.source is Source.UNIFIED_AUDIT_LOG)
    reads = counts.get("MailItemsAccessed", 0)
    sent = counts.get("Send", 0) + counts.get("SendAs", 0) + counts.get("SendOnBehalf", 0)
    files = sum(counts.get(op, 0) for op in ("FileDownloaded", "FileAccessed", "FileSyncDownloadedFull"))
    parts = []
    if reads:
        parts.append(f"{reads} mailbox read operation(s)")
    if sent:
        subjects = sorted({s for f in findings if f.detection == "mail.send_from_unfamiliar" for s in f.facts.get("payment_subjects", [])})
        parts.append(f"{sent} email(s) sent" + (f" (payment-related: {'; '.join(subjects[:2])})" if subjects else ""))
    if files:
        parts.append(f"{files} file operation(s)")
    return {
        "answer": ", ".join(parts) + "." if parts else "No mail, file or send activity attributed to the attacker.",
        "mail_reads": reads, "emails_sent": sent, "file_operations": files,
        "evidence": [e.event_id for e in activity if e.operation in ("MailItemsAccessed", "Send", "SendAs", "FileDownloaded")][:50],
    }


def _still_active(user, activity, user_events, events, log_end, verdict) -> dict[str, Any]:
    if verdict == "no_evidence" or not activity or log_end is None:
        return {"answer": "Not applicable.", "evidence": []}
    in_place = [e for e in activity if e.source is Source.MAILBOX_STATE]
    activity = [e for e in activity if e.source is not Source.MAILBOX_STATE]
    if in_place and not activity:
        return {"answer": "Yes. The attacker's rule or forwarding is still configured on the mailbox at collection time, "
                          "and the logs hold nothing else from them, so how they got in is older than this evidence.",
                "evidence": [e.event_id for e in in_place]}
    # A replayed, already revoked session (AADSTS50133) is the attacker trying, not the attacker getting in.
    replayed = [e for e in activity if e.success is False and e.details.get("error_code") == 50133]
    activity = [e for e in activity if e not in replayed]
    if not activity:
        return {"answer": "Not applicable.", "evidence": []}
    last = activity[-1]
    remediation = [
        e for e in events
        if e.timestamp > last.timestamp and e.operation.lower() in REMEDIATION_OPERATIONS
        # Ask about this account, not the last record's: a damaged record can have no user at all.
        and user and (e.user == user or user in str(e.details.get("targets", "")))
    ]
    if remediation:
        first_fix = remediation[0]
        # AADSTS50133: a revoked session was presented again. The attacker still holds the old token and is trying.
        replays = sorted({e.event_id: e for e in replayed + user_events if e.timestamp > first_fix.timestamp
                          and e.success is False and e.details.get("error_code") == 50133}.values(),
                         key=lambda e: e.timestamp)
        if replays:
            return {"answer": f"Still trying. Remediation ({first_fix.operation}) at {_iso(first_fix.timestamp)}, then "
                              f"{len(replays)} sign-in(s) replayed the revoked session (AADSTS50133), the last at "
                              f"{_iso(replays[-1].timestamp)}. The attacker still holds the old token: confirm every "
                              "device, app credential and MFA method they added is gone.",
                    "evidence": [last.event_id, first_fix.event_id] + [e.event_id for e in replays[-5:]]}
        return {"answer": f"Remediation seen after the last attacker activity: {first_fix.operation} at "
                          f"{_iso(first_fix.timestamp)}. Confirm sessions were revoked as well.",
                "evidence": [last.event_id, first_fix.event_id]}
    gap = log_end - last.timestamp
    hours = int(gap.total_seconds() // 3600)
    return {
        "answer": (f"Assume yes. Last attacker activity was {_iso(last.timestamp)}, {hours}h before the end of these logs, "
                   "and no password reset, session revocation or rule removal appears after it.")
        if gap <= timedelta(days=7) else
        (f"Unknown. Last attacker activity was {_iso(last.timestamp)}, more than a week before the logs end, "
         "and no remediation appears. Treat access as live until sessions are revoked."),
        "evidence": [last.event_id],
    }


def _is_google(user_events: list[Event]) -> bool:
    """The account lives in Google Workspace: its evidence is Google's, with no Microsoft records."""
    sources = {e.source for e in user_events}
    return bool(sources & {Source.GOOGLE_LOGIN, Source.GOOGLE_AUDIT}) and not sources & {
        Source.ENTRA_SIGNIN, Source.UNIFIED_AUDIT_LOG, Source.ENTRA_AUDIT}


def _google_remediation(user: str | None, findings: list[Finding], attacker_ips: list[str]) -> list[dict[str, str]]:
    who = user or "<user>"
    detections = {f.detection: f for f in findings if f.severity in ("high", "medium")}
    steps = [
        {"step": "Reset the sign-in cookies and the password", "why": "A stolen session cookie survives a password change.",
         "command": f"# Admin console > Directory > Users > {who} > Security > Sign-in cookies > Reset, then Reset password"},
    ]
    forwarding = detections.get("google.forwarding_out_of_domain")
    if forwarding:
        steps.append({"step": "Turn off the forwarding and remove the filters that use it",
                      "why": f"Mail is copied to {forwarding.facts.get('forward_to')}.",
                      "command": f"# Gmail settings for {who} > Forwarding and POP/IMAP > Disable forwarding; Filters and "
                                 "blocked addresses > delete filters that forward, delete or archive"})
    grant = detections.get("google.oauth_mail_grant")
    if grant:
        steps.append({"step": f"Revoke the access token of '{grant.facts.get('app')}'",
                      "why": "The app keeps reading mail without the password.",
                      "command": f"# Admin console > Directory > Users > {who} > Security > Connected applications > "
                                 f"remove '{grant.facts.get('app')}' (client {grant.facts.get('client_id')}); block it in "
                                 "Security > API controls > App access control"})
    if "google.account_security_changed" in detections:
        steps.append({"step": "Restore the recovery email, phone and 2-step verification",
                      "why": "Changed recovery details let the attacker reset the password again.",
                      "command": f"# Admin console > Directory > Users > {who} > Security: check recovery details and "
                                 "2-step verification, then require re-enrollment"})
    if attacker_ips:
        steps.append({"step": "Look for the attacker IPs across the domain", "why": "BEC actors often take more than one account.",
                      "command": "# Admin console > Reporting > Audit and investigation > User log events, filter IP address: "
                                 + ", ".join(attacker_ips)})
    steps.append({"step": "Check the account's mail sent during the incident",
                  "why": "Payment-change emails are the actual fraud.",
                  "command": f"# Admin console > Reporting > Email log search, sender {who}, the incident's dates"})
    return steps


def _remediation(user: str | None, findings: list[Finding], attacker_ips: list[str]) -> list[dict[str, str]]:
    who = user or "<user>"
    steps = [
        {"step": "Revoke all sessions and refresh tokens", "why": "Stolen tokens survive a password reset.",
         "command": f"Revoke-MgUserSignInSession -UserId '{who}'"},
        {"step": "Reset the password and require MFA re-registration review", "why": "Remove the attacker's known credential.",
         "command": f"Update-MgUser -UserId '{who}' -PasswordProfile @{{ForceChangePasswordNextSignIn=$true; Password='<new>'}}"},
    ]
    detections = {f.detection: f for f in findings if f.severity in ("high", "medium")}
    if any(d.startswith("okta.") for d in detections):
        steps.insert(0, {"step": "Clear the user's Okta sessions and reset their factors",
                         "why": "The attacker's Okta session and any factor they enrolled sign them straight back in to "
                                "Microsoft 365.",
                         "command": f"# Okta Admin Console > Directory > People > {who} > More Actions > Clear User "
                                    "Sessions, then Reset Multifactor (or DELETE /api/v1/users/<id>/sessions)"})
    for f in findings:
        if f.detection in ("mailbox.suspicious_inbox_rule", "mailbox.rule_in_place") and f.severity in ("high", "medium"):
            steps.append({"step": f"Remove inbox rule '{f.facts.get('rule_name')}'", "why": "It hides or diverts mail.",
                          "command": f"Get-InboxRule -Mailbox '{who}' | Where-Object Name -eq '{f.facts.get('rule_name')}' | Remove-InboxRule"})
    forwarding = detections.get("mailbox.external_forwarding") or detections.get("mailbox.forwarding_in_place")
    if forwarding:
        steps.append({"step": "Turn off external forwarding", "why": f"Mail is copied to {forwarding.facts.get('forward_to')}.",
                      "command": f"Set-Mailbox -Identity '{who}' -ForwardingSmtpAddress $null -ForwardingAddress $null -DeliverToMailboxAndForward $false"})
    if "identity.mfa_method_added" in detections:
        steps.append({"step": "Remove the MFA method the attacker registered", "why": "It lets them pass MFA after the reset.",
                      "command": f"Get-MgUserAuthenticationMethod -UserId '{who}'  # delete the method added during the incident"})
    if "identity.oauth_consent" in detections:
        app = detections["identity.oauth_consent"].facts.get("app")
        steps.append({"step": f"Remove the consent grant and disable '{app}'", "why": "The app keeps mail access without the user's password.",
                      "command": f"Get-MgServicePrincipal -Filter \"displayName eq '{app}'\" | ForEach-Object {{ Get-MgServicePrincipalOauth2PermissionGrant -ServicePrincipalId $_.Id | Remove-MgOauth2PermissionGrant; Update-MgServicePrincipal -ServicePrincipalId $_.Id -AccountEnabled:$false }}"})
    if "identity.app_credential_added" in detections:
        app = detections["identity.app_credential_added"].facts.get("app")
        steps.append({"step": f"Remove the credentials and owners added to '{app}'", "why": "An app secret keeps working after every password reset.",
                      "command": f"Get-MgServicePrincipal -Filter \"displayName eq '{app}'\" | ForEach-Object {{ $_.PasswordCredentials; $_.KeyCredentials }}  # remove those created during the incident with Remove-MgServicePrincipalPassword / Remove-MgApplicationPassword"})
    if "identity.privilege_change" in detections:
        steps.append({"step": "Undo the role or policy changes made during the incident", "why": "Admin rights or a weakened policy let the attacker back in.",
                      "command": "Get-MgAuditLogDirectoryAudit -Filter \"category eq 'RoleManagement' or category eq 'Policy'\" -Top 50"})
    if "files.anonymous_sharing" in detections:
        steps.append({"step": "Delete the sharing links the attacker created", "why": "Anyone with the link can still download the files.",
                      "command": f"# SharePoint admin center > Active sites > the user's OneDrive > Sharing: remove 'Anyone' links created during the incident"})
    if "signin.first_party_tool_abuse" in detections and detections["signin.first_party_tool_abuse"].severity == "high":
        app = detections["signin.first_party_tool_abuse"].facts.get("app")
        app_id = detections["signin.first_party_tool_abuse"].facts.get("app_id")
        steps.append({"step": f"Limit {app} to the people who need it", "why": "Microsoft's developer tools skip the consent prompt, which is what the pasted-link lure abuses.",
                      "command": f"$sp = Get-MgServicePrincipal -Filter \"appId eq '{app_id}'\"; if (-not $sp) {{ $sp = New-MgServicePrincipal -AppId '{app_id}' }}; Update-MgServicePrincipal -ServicePrincipalId $sp.Id -AppRoleAssignmentRequired:$true  # then assign your admins to it"})
    if "identity.helpdesk_reset_takeover" in detections:
        steps.append({"step": "Tighten how the help desk verifies callers", "why": "A caller posing as this user got the password and MFA reset.",
                      "command": "# Require a call-back to the number on file or a manager's approval before any password or MFA reset; use Temporary Access Pass with in-person verification"})
    if "teams.external_helpdesk_chat" in detections:
        steps.append({"step": "Allow Teams chats only from organizations you work with", "why": "The fake help desk reached staff from its own tenant.",
                      "command": "Set-CsTenantFederationConfiguration -AllowFederatedUsers $true -AllowedDomains (New-CsEdgeAllowList -AllowedDomain 'partner.example')  # list your real partners"})
    if "signin.device_code_phish" in detections:
        steps.append({"step": "Block the device code flow with Conditional Access", "why": "Stops the same lure working on the next person.",
                      "command": "# Entra admin center > Conditional Access > new policy > Conditions > Authentication flows > Device code flow > Block"})
    if "mailbox.permission_granted" in detections:
        steps.append({"step": "Review and remove unexpected mailbox permissions", "why": "Delegated access is a second way back in.",
                      "command": f"Get-MailboxPermission -Identity '{who}' | Where-Object {{ -not $_.IsInherited }}"})
    if "mail.send_from_unfamiliar" in detections:
        steps.append({"step": "Warn everyone who received mail from the attacker", "why": "Payment-change emails are the actual fraud.",
                      "command": f"Get-MessageTraceV2 -SenderAddress '{who}' -StartDate (Get-Date).AddDays(-10)"})
    for f in findings:
        if f.detection == "identity.device_registered" and f.severity in ("high", "medium"):
            steps.append({"step": f"Delete the device '{f.facts.get('device')}' the attacker registered",
                          "why": "Its Primary Refresh Token signs the attacker back in after a password reset.",
                          "command": f"Get-MgUserRegisteredDevice -UserId '{who}'  # then Remove-MgDevice -DeviceId <id> for '{f.facts.get('device')}'"})
    if "identity.mfa_swap" in detections:
        steps.append({"step": "Restore the user's own MFA methods", "why": "The attacker replaced them with theirs.",
                      "command": f"Get-MgUserAuthenticationMethod -UserId '{who}'  # remove every method registered during the incident, then re-register with the user in person"})
    for f in findings:
        if f.severity not in ("high", "medium"):
            continue
        if f.detection == "mailflow.inbound_connector":
            steps.append({"step": f"Remove the inbound connector '{f.facts.get('connector')}'",
                          "why": "It lets the attacker's servers send trusted mail into the tenant, and has been used to come back in.",
                          "command": f"Remove-InboundConnector -Identity '{f.facts.get('connector')}'"})
        elif f.detection == "mailflow.transport_rule":
            steps.append({"step": f"Remove the mail flow rule '{f.facts.get('rule')}'", "why": "It copies or unfilters mail for every mailbox.",
                          "command": f"Remove-TransportRule -Identity '{f.facts.get('rule')}'"})
        elif f.detection == "identity.backdoor_admin":
            steps.append({"step": f"Delete the backdoor account {f.facts.get('account')}", "why": f"The attacker created it and gave it {f.facts.get('role')}.",
                          "command": f"Remove-MgUser -UserId '{f.facts.get('account')}'  # after saving its audit trail"})
    if "evasion.audit_tampering" in detections:
        steps.append({"step": "Turn auditing back on", "why": "The attacker switched it off; nothing after that is reliably logged.",
                      "command": "Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled $true; Get-MailboxAuditBypassAssociation | Where-Object AuditBypassEnabled | Set-MailboxAuditBypassAssociation -AuditBypassEnabled $false"})
    if "mailflow.auto_forward_enabled" in detections:
        steps.append({"step": "Block automatic external forwarding again", "why": "It lets inbox-rule forwarding leave the tenant.",
                      "command": "Set-HostedOutboundSpamFilterPolicy -Identity Default -AutoForwardingMode Off; Get-RemoteDomain | Set-RemoteDomain -AutoForwardEnabled $false"})
    if "mailflow.power_automate_flow" in detections:
        steps.append({"step": "Disable the Power Automate flows created during the incident", "why": "Flows keep forwarding mail after a password reset.",
                      "command": f"# Power Platform admin center > Environments > Default > Flows, owner {who}"})
    if attacker_ips:
        steps.append({"step": "Block the attacker IPs with a Conditional Access named location", "why": "Stops the same infrastructure coming back.",
                      "command": "# Entra admin center > Protection > Conditional Access > Named locations: " + ", ".join(attacker_ips)})
    steps.append({"step": "Search the other mailboxes for the same IPs and rules", "why": "BEC actors often take more than one account.",
                  "command": "case-zero triage <evidence> covers every user in the export; widen the export if it was scoped to one user."})
    return steps


def _limitations(ingested: IngestResult, events, skipped, findings, enricher) -> list[dict[str, str]]:
    notes = []
    summary = ingested.summary()
    for source in summary["missing_sources"]:
        label = {"ual": "Unified Audit Log", "entra_signin": "Entra sign-in logs", "entra_audit": "Entra audit logs",
                 "google_login": "Google Workspace login audit",
                 "google_audit": "Google Workspace account and token audit", "okta": "Okta System Log"}[source]
        affected = [s["title"] for s in skipped if source in s["missing_sources"]]
        notes.append({"topic": f"No {label} provided",
                      "detail": "These checks could not run: " + "; ".join(affected) + "." if affected else f"No {label} in the evidence."})
    microsoft = "microsoft365" in summary["platforms"]
    if "google" in summary["platforms"]:
        notes.append({"topic": "What was read in Gmail",
                      "detail": "The Google Workspace login, account and token audit doesn't record which messages were "
                                "opened. Gmail log events in BigQuery or the security investigation tool can."})
    if microsoft and not any(e.operation == "MailItemsAccessed" for e in events if e.source is Source.UNIFIED_AUDIT_LOG):
        notes.append({"topic": "Which emails were read",
                      "detail": "No MailItemsAccessed records. They require Audit Premium (E5) or the expanded audit logging "
                                "Microsoft rolled out to E3. Without them nobody can say which messages the attacker opened."})
    if summary["first_event"] and summary["last_event"]:
        first = datetime.fromisoformat(summary["first_event"].replace("Z", "+00:00"))
        last = datetime.fromisoformat(summary["last_event"].replace("Z", "+00:00"))
        if last - first < timedelta(days=7):
            notes.append({"topic": "Short time window",
                          "detail": f"The logs cover {(last - first).days} day(s). Normal behavior needs about a week, "
                                    "so some unfamiliar-source checks may over- or under-report."})
    if summary["unrecognized_records"] or summary["rejected_records"]:
        notes.append({"topic": "Records that could not be read",
                      "detail": f"{summary['unrecognized_records']} unrecognized and {summary['rejected_records']} rejected records "
                                "were left out. The ingest report lists each one."})
    unknown = sorted({ip for f in findings for ip in f.ips if (info := enricher.info(ip)) and info.hosting is None})
    if unknown:
        notes.append({"topic": "IP ownership unknown",
                      "detail": "No ASN data for " + ", ".join(unknown[:10]) + ". Supply --ip-db with an iptoasn.com "
                                "file to tell hosting from residential."})
    tampered = sorted((f for f in findings if f.detection == "evasion.audit_tampering"), key=lambda f: f.timestamp)
    if tampered:
        first_off = tampered[0]
        notes.append({"topic": "Auditing was tampered with",
                      "detail": f"{first_off.summary} ({_iso(first_off.timestamp)}). Records after that point may be "
                                "missing, so a quiet account or a quiet tenant after it is not evidence of innocence."})
    if microsoft:
        notes.append({"topic": "Retention",
                      "detail": "Audit Standard keeps logs for 180 days. Anything older than the export window is invisible here."})
    if "google" in summary["platforms"]:
        notes.append({"topic": "Retention",
                      "detail": "Google keeps Reports API activity for about six months. Anything older than the export "
                                "window is invisible here, and forwarding set before it won't show up."})
    return notes
