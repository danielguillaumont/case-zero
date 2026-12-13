"""Reporting clocks: every notification deadline an incident starts, and the facts each report needs.

Deadlines are computed from the times the responder gives (when the organization became aware, when it determined
the incident was material or a cybersecurity incident, when it classified it as major). The case itself never
decides those moments: they are legal judgements. What the case does supply is the facts, each with the records
that support it. A fact the evidence can't support is left blank and marked for a person to fill in.

This is a calculator for the deadlines named below, not legal advice. Sector, national and contractual rules can
add or shorten clocks; the regimes' own texts are cited so each date can be checked.
"""

from __future__ import annotations

import calendar
import re
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta, timezone, tzinfo
from typing import Any, Callable, Collection

ISO = "%Y-%m-%dT%H:%M:%SZ"


class ClockError(ValueError):
    pass


# ------------------------------------------------------------------ time zones and calendars


def parse_zone(text: str | None) -> tzinfo:
    """``UTC``, a fixed offset such as ``+01:00``, or an IANA name when the system has the time zone database."""
    if not text or text.upper() in ("UTC", "Z"):
        return timezone.utc
    match = re.fullmatch(r"([+-])(\d{1,2}):?(\d{2})", text)
    if match:
        sign = 1 if match.group(1) == "+" else -1
        hours, minutes = int(match.group(2)), int(match.group(3))
        if hours > 14 or minutes > 59:
            raise ClockError(f"{text!r} is not a valid UTC offset.")
        return timezone(sign * timedelta(hours=hours, minutes=minutes), text)
    try:
        from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
    except ImportError:  # pragma: no cover - every supported Python has zoneinfo
        raise ClockError("Time zone names need zoneinfo; give an offset such as +01:00 instead.") from None
    try:
        return ZoneInfo(text)
    except (ZoneInfoNotFoundError, ValueError):
        raise ClockError(f"Unknown time zone {text!r}. This system may lack the time zone database: "
                         "give an offset such as +01:00, or install the tzdata package.") from None


def parse_time(text: str, zone: tzinfo = timezone.utc) -> datetime:
    """An ISO 8601 time. Without an offset it is read in ``zone``."""
    try:
        value = datetime.fromisoformat(text.strip().replace("Z", "+00:00"))
    except ValueError:
        raise ClockError(f"{text!r} is not an ISO 8601 time such as 2026-12-13T09:00Z.") from None
    if value.tzinfo is None:
        value = value.replace(tzinfo=zone)
    return value.astimezone(timezone.utc)


def _nth_weekday(year: int, month: int, weekday: int, n: int) -> date:
    """The nth weekday (0 Monday) of a month; n = -1 for the last."""
    if n > 0:
        first = date(year, month, 1)
        return first + timedelta(days=(weekday - first.weekday()) % 7 + 7 * (n - 1))
    last = date(year, month, calendar.monthrange(year, month)[1])
    return last - timedelta(days=(last.weekday() - weekday) % 7)


def _observed(day: date) -> date:
    return day - timedelta(days=1) if day.weekday() == 5 else day + timedelta(days=1) if day.weekday() == 6 else day


def us_federal_holidays(year: int) -> set[date]:
    """US federal holidays (5 U.S.C. 6103), on the day they are observed. The SEC is closed on these."""
    return {
        _observed(date(year, 1, 1)), _nth_weekday(year, 1, 0, 3), _nth_weekday(year, 2, 0, 3),
        _nth_weekday(year, 5, 0, -1), _observed(date(year, 6, 19)), _observed(date(year, 7, 4)),
        _nth_weekday(year, 9, 0, 1), _nth_weekday(year, 10, 0, 2), _observed(date(year, 11, 11)),
        _nth_weekday(year, 11, 3, 4), _observed(date(year, 12, 25)),
        _observed(date(year + 1, 1, 1)),  # a Saturday New Year's Day is observed on 31 December
    }


def _us_eastern_offset(moment: datetime) -> timedelta:
    """US Eastern time without the time zone database: DST from 2 a.m. on the second Sunday of March to 2 a.m.
    on the first Sunday of November (15 U.S.C. 260a)."""
    year = moment.year
    start = datetime.combine(_nth_weekday(year, 3, 6, 2), time(7), timezone.utc)  # 2 a.m. EST
    end = datetime.combine(_nth_weekday(year, 11, 6, 1), time(6), timezone.utc)  # 2 a.m. EDT
    return timedelta(hours=-4) if start <= moment.astimezone(timezone.utc) < end else timedelta(hours=-5)


def _eastern(moment: datetime) -> datetime:
    return moment.astimezone(timezone(_us_eastern_offset(moment)))


def _from_eastern(day: date, at: time) -> datetime:
    guess = datetime.combine(day, at, timezone(timedelta(hours=-5)))
    return datetime.combine(day, at, timezone(_us_eastern_offset(guess))).astimezone(timezone.utc)


def add_months(moment: datetime, months: int) -> datetime:
    """Same day of the month, clamped to the month's last day (31 January + 1 month = 28 or 29 February)."""
    month = moment.month - 1 + months
    year, month = moment.year + month // 12, month % 12 + 1
    return moment.replace(year=year, month=month, day=min(moment.day, calendar.monthrange(year, month)[1]))


def next_working_noon(moment: datetime, zone: tzinfo, holidays: Collection[date]) -> datetime | None:
    """For a deadline on a weekend or holiday in ``zone``: 12:00 on the next working day. None if it isn't one."""
    local = moment.astimezone(zone)
    day = local.date()
    if day.weekday() < 5 and day not in holidays:
        return None
    while day.weekday() >= 5 or day in holidays:
        day += timedelta(days=1)
    return datetime.combine(day, time(12), zone).astimezone(timezone.utc)


# ------------------------------------------------------------------ regimes


@dataclass(frozen=True)
class Times:
    aware: datetime
    determined: datetime | None = None  # materiality (SEC) or "a cybersecurity incident has occurred" (NYDFS)
    classified: datetime | None = None  # classified as major (DORA)
    extortion_paid: datetime | None = None
    zone: tzinfo = timezone.utc
    holidays: frozenset[date] = frozenset()
    dora_strict: bool = False  # credit institutions, CCPs, trading venues, NIS2 essential or important entities


@dataclass(frozen=True)
class Regime:
    id: str
    name: str
    who: str
    citation: str
    url: str
    deadlines: Callable[[Times], list[dict[str, Any]]]
    facts: tuple[str, ...]
    by_hand: tuple[str, ...]


def _due(report: str, due: datetime | None, rule: str, anchor: str, note: str = "") -> dict[str, Any]:
    return {"report": report, "due": due, "rule": rule, "anchor": anchor, "note": note}


def _gdpr(t: Times) -> list[dict[str, Any]]:
    return [_due("Notify the supervisory authority", t.aware + timedelta(hours=72),
                 "Without undue delay and, where feasible, within 72 hours of becoming aware", "aware",
                 "Unless the breach is unlikely to result in a risk to people. Tell the people affected without undue "
                 "delay when the risk is high (Article 34).")]


def _nis2(t: Times) -> list[dict[str, Any]]:
    notification = t.aware + timedelta(hours=72)
    return [
        _due("Early warning to the CSIRT or competent authority", t.aware + timedelta(hours=24),
             "Without undue delay and within 24 hours of becoming aware of a significant incident", "aware"),
        _due("Incident notification", notification, "Within 72 hours of becoming aware", "aware",
             "Updates the early warning with an initial assessment, severity, impact and indicators of compromise."),
        _due("Final report", add_months(notification, 1), "Within one month after the incident notification",
             "incident notification", "A progress report instead, if the incident is still ongoing then."),
    ]


def _dora(t: Times) -> list[dict[str, Any]]:
    classified = t.classified or t.aware
    limit = t.aware + timedelta(hours=24)
    # Classified within the first 24 hours: 4 hours from classification, capped at 24 hours from awareness.
    # Classified later: 4 hours from classification (Article 5(2)).
    initial = min(classified + timedelta(hours=4), limit) if classified <= limit else classified + timedelta(hours=4)
    rows = []

    def extended(report: str, due: datetime, rule: str, anchor: str, strict_applies: bool) -> dict[str, Any]:
        later = None if (t.dora_strict and strict_applies) else next_working_noon(due, t.zone, t.holidays)
        note = ""
        if later:
            note = (f"Falls on a weekend or holiday: may be submitted by 12:00 on the next working day "
                    f"({later.astimezone(t.zone).strftime('%a %d %b %H:%M')}).")
        elif t.dora_strict and strict_applies:
            note = "No weekend or holiday extension for this entity."
        return _due(report, later or due, rule, anchor, note)

    rows.append(extended("Initial notification", initial,
                         "Within 4 hours of classifying the incident as major, and no later than 24 hours after "
                         "becoming aware of it", "classified as major", True))
    intermediate = initial + timedelta(hours=72)
    rows.append(extended("Intermediate report", intermediate,
                         "Within 72 hours of the initial notification (counted here from its deadline)",
                         "initial notification", True))
    rows.append(extended("Final report", add_months(intermediate, 1),
                         "Within one month of the latest intermediate report (counted here from its deadline)",
                         "intermediate report", False))
    return rows


def _sec(t: Times) -> list[dict[str, Any]]:
    if t.determined is None:
        return [_due("Form 8-K, Item 1.05", None, "Within four business days of determining the incident is material",
                     "materiality determination",
                     "Not started: give --determined once the materiality determination is made, without "
                     "unreasonable delay after discovery.")]
    day = _eastern(t.determined).date()
    holidays = us_federal_holidays(day.year) | us_federal_holidays(day.year + 1)
    count = 0
    while count < 4:
        day += timedelta(days=1)
        if day.weekday() < 5 and day not in holidays:
            count += 1
    return [_due("Form 8-K, Item 1.05", _from_eastern(day, time(17, 30)),
                 "Within four business days of determining the incident is material", "materiality determination",
                 "EDGAR accepts filings until 5:30 p.m. Eastern; weekends and federal holidays are not business days. "
                 "A delay is possible only on written notice from the Attorney General.")]


def _nydfs(t: Times) -> list[dict[str, Any]]:
    start = t.determined
    rows = [_due("Notify the Superintendent", start + timedelta(hours=72) if start else None,
                 "As promptly as possible and within 72 hours of determining a cybersecurity incident has occurred",
                 "determination", "" if start else "Not started: give --determined once the determination is made.")]
    if t.extortion_paid:
        rows.append(_due("Notice of the extortion payment", t.extortion_paid + timedelta(hours=24),
                         "Within 24 hours of the payment", "extortion payment"))
        rows.append(_due("Why the payment was necessary", t.extortion_paid + timedelta(days=30),
                         "Within 30 days of the payment", "extortion payment"))
    return rows


def _hipaa(t: Times) -> list[dict[str, Any]]:
    return [_due("Notify the individuals affected", t.aware + timedelta(days=60),
                 "Without unreasonable delay and no later than 60 calendar days after discovery", "discovery",
                 "Breaches of 500 or more people also go to HHS and the media in the same window; smaller ones to HHS "
                 "within 60 days of the end of the calendar year.")]


COMMON = ("what_happened", "when_started", "when_aware", "accounts", "data_touched", "ongoing", "actions", "root_cause")

REGIMES: dict[str, Regime] = {r.id: r for r in [
    Regime("gdpr", "GDPR personal data breach", "Controllers of EU personal data", "GDPR Articles 33 and 34",
           "https://eur-lex.europa.eu/eli/reg/2016/679/oj", _gdpr, COMMON + ("people_reached",),
           ("Categories of personal data and of people concerned", "Approximate number of people and records",
            "Name and contact of the data protection officer", "Likely consequences for the people affected")),
    Regime("uk_gdpr", "UK GDPR personal data breach", "Controllers of UK personal data (report to the ICO)",
           "UK GDPR Articles 33 and 34", "https://ico.org.uk/for-organisations/report-a-breach/", _gdpr,
           COMMON + ("people_reached",),
           ("Categories of personal data and of people concerned", "Approximate number of people and records",
            "Name and contact of the data protection officer", "Likely consequences for the people affected")),
    Regime("nis2", "NIS2 significant incident", "Essential and important entities in the EU",
           "Directive (EU) 2022/2555, Article 23", "https://eur-lex.europa.eu/eli/dir/2022/2555/oj", _nis2,
           COMMON + ("indicators",),
           ("Whether the incident is suspected to be unlawful or malicious", "Possible cross-border impact",
            "Severity and impact on the services provided")),
    Regime("dora", "DORA major ICT-related incident", "EU financial entities",
           "Regulation (EU) 2022/2554, Article 19; Delegated Regulation (EU) 2025/301, Article 5",
           "https://eur-lex.europa.eu/eli/reg_del/2025/301/oj", _dora, COMMON + ("indicators", "money"),
           ("Classification criteria met (clients, duration, geography, data losses, criticality, economic impact)",
            "Services and functions affected", "Whether other financial entities or providers are affected")),
    Regime("sec", "SEC material cybersecurity incident", "US public companies",
           "Form 8-K Item 1.05 (17 CFR 229.106 and 249.308)", "https://www.sec.gov/files/form8-k.pdf", _sec,
           ("what_happened", "when_started", "data_touched", "ongoing", "money"),
           ("Why the incident is material", "Material impact, or reasonably likely impact, on the company's financial "
            "condition and results of operations")),
    Regime("nydfs", "NYDFS cybersecurity incident", "Entities licensed by the New York DFS",
           "23 NYCRR 500.17", "https://www.dfs.ny.gov/cybersecurity/submissions-notifications", _nydfs,
           COMMON + ("indicators", "money"), ("Whether nonpublic information was affected",)),
    Regime("hipaa", "HIPAA breach of unsecured PHI", "US covered entities and business associates",
           "45 CFR 164.404 to 164.410", "https://www.hhs.gov/hipaa/for-professionals/breach-notification/", _hipaa,
           COMMON + ("people_reached",), ("Whether protected health information was in the mail or files touched",
                                          "The four-factor risk assessment (45 CFR 164.402)")),
]}


# ------------------------------------------------------------------ facts from the case


def _compromised(case: dict[str, Any]) -> list[dict[str, Any]]:
    return [a for a in case.get("accounts", []) if a.get("verdict") in ("confirmed", "likely") and a.get("user")]


def facts(case: dict[str, Any], times: Times, journal: list[dict[str, Any]] | None = None) -> dict[str, dict[str, Any]]:
    """Each fact as {label, value, evidence}. value None means the evidence can't support it."""
    accounts = _compromised(case)

    def fact(label: str, value: str | None, evidence: list[str] | None = None) -> dict[str, Any]:
        return {"label": label, "value": value, "evidence": sorted(set(evidence or []))[:12]}

    first = sorted((a for a in accounts if a.get("first_attacker_activity")), key=lambda a: a["first_attacker_activity"])
    touched = [a["answers"]["touched"] for a in accounts if a.get("answers", {}).get("touched")]
    reads = sum(t.get("mail_reads", 0) for t in touched)
    sent = sum(t.get("emails_sent", 0) for t in touched)
    files = sum(t.get("file_operations", 0) for t in touched)
    active = [a for a in accounts if str(a["answers"].get("still_active", {}).get("answer", "")).startswith("Assume yes")]
    actions = [e for e in journal or [] if e.get("kind") == "action"]
    notify = case.get("notify") or {}
    recipients = notify.get("people") or []
    blast = (case.get("blast_radius") or {}).get("indicators") or {}
    money = case.get("money") or {}
    posture = case.get("posture") or {}
    return {
        "what_happened": fact("What happened", case.get("verdict_text") and (
            f"{case['verdict_text']}. "
            + "; ".join(f"{a['user']}: {a['answers']['mfa_bypass']['answer']}" for a in accounts[:3]
                        if a.get("answers", {}).get("mfa_bypass"))
        ) if accounts else None, [e for a in accounts for e in a["answers"]["compromised"].get("evidence", [])][:12]),
        "when_started": fact("When it started", first[0]["first_attacker_activity"] if first else None,
                             [e for e in first[0]["answers"]["first_access"].get("evidence", []) if not e.startswith("web:")]
                             if first else []),
        "when_aware": fact("When the organization became aware", times.aware.strftime(ISO)),
        "accounts": fact("Accounts compromised", ", ".join(a["user"] for a in accounts) if accounts else None,
                         [e for a in accounts for e in a["answers"]["compromised"].get("evidence", [])[:2]]),
        "data_touched": fact("What the attacker touched",
                             f"{reads} mailbox read operation(s), {sent} email(s) sent, {files} file operation(s)"
                             if touched else None, [e for t in touched for e in t.get("evidence", [])]),
        "people_reached": fact("People who received the attacker's mail",
                               f"{len(recipients)} recipient(s)" if recipients else None,
                               [e for r in recipients for e in (r.get("evidence") or [])][:12]),
        "ongoing": fact("Is it still going on",
                        (f"Assume yes for {', '.join(a['user'] for a in active)}: no session revocation appears after "
                         "the last attacker activity." if active else "No attacker activity after containment in these logs.")
                        if accounts else None, [e for a in active for e in a["answers"]["still_active"].get("evidence", [])]),
        "actions": fact("What has been done", "; ".join(f"{e.get('at', '')[:16]} {e['text']}" for e in actions[:8])
                        if actions else None, [f"journal:{e.get('seq')}" for e in actions[:8]]),
        "root_cause": fact("Root cause", posture.get("root_cause")),
        "indicators": fact("Indicators of compromise",
                           ", ".join((blast.get("ips") or []) + (blast.get("oauth_app_ids") or [])) or None),
        "money": fact("Money at risk", money.get("summary") if money.get("counterparties") or money.get("lookalikes") else None,
                      [e for row in money.get("counterparties", []) for e in row.get("evidence", [])]),
    }


# ------------------------------------------------------------------ the whole calculation


def compute(case: dict[str, Any], times: Times, regimes: Collection[str], now: datetime,
            journal: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    unknown = [r for r in regimes if r not in REGIMES]
    if unknown:
        raise ClockError(f"Unknown regime(s) {', '.join(unknown)}; choose from {', '.join(REGIMES)}.")
    known = facts(case, times, journal)
    out = []
    for regime_id in regimes:
        regime = REGIMES[regime_id]
        rows = []
        for row in regime.deadlines(times):
            due = row["due"]
            rows.append({
                **row,
                "due": due.strftime(ISO) if due else None,
                "due_local": due.astimezone(times.zone).strftime("%a %d %b %Y %H:%M") if due else None,
                "hours_left": round((due - now).total_seconds() / 3600, 1) if due else None,
                "status": "not_started" if due is None else "overdue" if due <= now else
                          "due_soon" if due - now <= timedelta(hours=24) else "open",
            })
        out.append({
            "regime": regime.id, "name": regime.name, "who": regime.who, "citation": regime.citation, "url": regime.url,
            "deadlines": rows,
            "facts": [{"key": key, **known[key]} for key in regime.facts],
            "by_hand": list(regime.by_hand),
        })
    nearest = min((d for r in out for d in r["deadlines"] if d["due"] and d["status"] != "overdue"),
                  key=lambda d: d["due"], default=None)
    return {
        "aware": times.aware.strftime(ISO),
        "determined": times.determined.strftime(ISO) if times.determined else None,
        "classified": times.classified.strftime(ISO) if times.classified else None,
        "zone": str(times.zone),
        "now": now.strftime(ISO),
        "case_sha256": case.get("case_sha256"),
        "next_deadline": nearest,
        "regimes": out,
        "disclaimer": "Deadlines as the cited texts set them, from the times given. Not legal advice: national, sector "
                      "and contract rules can add or shorten clocks.",
    }


def markdown(result: dict[str, Any]) -> str:
    """A notification fact sheet: deadlines, then each regime's facts with their records, blanks marked."""
    lines = ["# Reporting clocks and notification facts", "",
             f"Aware: {result['aware']}. Times shown in {result['zone']}. Case fingerprint `{result['case_sha256']}`.", "",
             f"> {result['disclaimer']}", ""]
    lines += ["| Regime | Report | Due | Status | Rule |", "|---|---|---|---|---|"]
    for regime in result["regimes"]:
        for row in regime["deadlines"]:
            status = {"overdue": "OVERDUE", "due_soon": f"due in {row['hours_left']} h", "open": f"{row['hours_left']} h left",
                      "not_started": "not started"}[row["status"]]
            lines.append(f"| {regime['name']} | {row['report']} | {row['due_local'] or '-'} | {status} | {row['rule']} |")
    for regime in result["regimes"]:
        lines += ["", f"## {regime['name']}", "", f"{regime['who']}. {regime['citation']}: {regime['url']}", ""]
        for row in regime["deadlines"]:
            if row["note"]:
                lines.append(f"* **{row['report']}:** {row['note']}")
        lines += ["", "| Fact | From the case | Records |", "|---|---|---|"]
        for item in regime["facts"]:
            value = (item["value"] or "**Not supported by the evidence: fill in by hand.**").replace("|", "\\|")
            lines.append(f"| {item['label']} | {value} | {', '.join(f'`{e}`' for e in item['evidence'][:4])} |")
        for need in regime["by_hand"]:
            lines.append(f"| {need} | **To fill in by hand.** | |")
    return "\n".join(lines) + "\n"
