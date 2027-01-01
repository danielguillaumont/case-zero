"""Checks for what attackers did in late 2026: moved sessions, payroll diversion, cover-ups, mass phishing from a
stolen mailbox, Direct Send spoofing, stolen application secrets, Graph API harvesting and Copilot reconnaissance.

Part of the detection pack: this file's bytes count toward the pack's version hash.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from datetime import timedelta

from casezero.baseline import is_scripted, ua_family
from casezero.detections import (
    Context, Finding, _bursts, _group, _ip_label, _minutes, _obj, _successful_signins, detection,
)
from casezero.model import Event, Source

SENDS = ("Send", "SendAs", "SendOnBehalf")
DELETES = ("SoftDelete", "HardDelete", "MoveToDeletedItems")
_BOUNCE = re.compile(r"^(undeliverable|delivery status notification|mail delivery failed|automatic reply|out of office|"
                     r"undelivered mail|returned mail|read:|not read:)", re.I)
_REPLY = re.compile(r"^\s*(?:(?:re|aw|sv|antw|res|fw|fwd)\s*:\s*)+", re.I)
_PAYROLL = re.compile(r"direct deposit|payment election|payroll|pay ?slip|pay ?stub|salary|bank account (?:change|update)|"
                      r"workday|adp\b|gusto|paychex|paylocity|bamboohr", re.I)


def _unfamiliar(ctx: Context, event: Event) -> bool:
    """An address that is not part of this user's normal, judged at the time of the action."""
    return bool(event.ip) and not (ctx.baseline.familiar_source(event.user, event.ip, event.timestamp)
                                   or ctx.baseline.routine(event.user, event.ip))


def stolen_tokens(ctx: Context) -> set[str]:
    """Token IDs minted in sign-ins from infrastructure the user never uses. An action carrying one is the thief's,
    whatever address the log shows for it."""
    found = set()
    for event in _successful_signins(ctx):
        token = event.details.get("token_id")
        if not token or not _unfamiliar(ctx, event):
            continue
        info = ctx.baseline.enricher.info(event.ip)
        if (info and info.hosting or is_scripted(event.user_agent)) and not ctx.baseline.known_device(event):
            found.add(str(token))
    return found


def _by_thief(ctx: Context, events: list[Event]) -> list[tuple[Event, str | None]]:
    """The events an intruder made: from an unfamiliar address, or with a token minted on one. Each with its address."""
    tokens = getattr(ctx, "_stolen", None)
    if tokens is None:
        tokens = stolen_tokens(ctx)
        ctx._stolen = tokens
    return [(e, e.ip if _unfamiliar(ctx, e) else None) for e in events
            if _unfamiliar(ctx, e) or e.details.get("token_id") in tokens]


def _pairs(found: list[tuple[Event, str | None]]) -> dict[str, list[tuple[Event, str | None]]]:
    grouped: dict[str, list[tuple[Event, str | None]]] = defaultdict(list)
    for event, ip in found:
        if event.user:
            grouped[event.user].append((event, ip))
    return grouped


def _subject(event: Event) -> str:
    return str(_obj(event.details.get("item")).get("Subject") or "")


def _affected(event: Event) -> list[str]:
    items = event.details.get("affectedItems")
    return [str(_obj(i).get("Subject") or "") for i in items] if isinstance(items, list) else []


def _ips(pairs: list[tuple[Event, str | None]]) -> list[str]:
    return sorted({ip for _, ip in pairs if ip})


def _from(ctx: Context, pairs: list[tuple[Event, str | None]]) -> str:
    ips = _ips(pairs)
    return f"from {_ip_label(ctx, ips[0])}" if ips else "with a token minted on the attacker's infrastructure"


# ---------------------------------------------------------------- one stolen session


@detection(
    "signin.session_moved", "A signed-in session turned up somewhere else", "initial_access", (Source.ENTRA_SIGNIN,),
    "The same session ID is used from the user's own network and then from a network the user never uses. A session "
    "moves with a laptop, but it does not change browser or jump to a rented server: that is a stolen cookie. Needs "
    "the session ID that newer sign-in exports carry.",
)
def _session_moved(ctx: Context):
    signins = [e for e in _successful_signins(ctx) if e.details.get("session_id") and e.details.get("token_id")]
    for (user, session), events in _group(signins, lambda e: (e.user, e.details["session_id"])).items():
        home = [e for e in events if e.ip and not _unfamiliar(ctx, e)]
        away = [e for e in events if _unfamiliar(ctx, e) and not ctx.baseline.known_device(e)]
        if not home or not away:
            continue
        own_clients = {ua_family(e.user_agent) for e in home}
        for ip, moved in _group(away, lambda e: e.ip).items():
            first = moved[0]
            if first.timestamp < home[0].timestamp:
                continue  # it began there: an ordinary unfamiliar sign-in, which other checks judge
            info = ctx.baseline.enricher.info(ip)
            signals = []
            if info and info.hosting:
                signals.append("a hosting or VPN network")
            if is_scripted(first.user_agent):
                signals.append(f"a scripted client ('{first.user_agent}')")
            elif ua_family(first.user_agent) not in own_clients:
                signals.append(f"a different browser ({ua_family(first.user_agent)})")
            country = first.country or (info.country if info else None)
            if country and country not in {e.country for e in home}:
                signals.append(f"another country ({country})")
            severity = "high" if len(signals) >= 2 else "medium" if signals else "low"
            yield Finding(
                "signin.session_moved", "A signed-in session turned up somewhere else", severity, "initial_access", user,
                first.timestamp,
                f"The session the user opened from {_ip_label(ctx, home[0].ip)} was used "
                f"{_minutes(home[0].timestamp, first.timestamp)} minutes later from {_ip_label(ctx, ip)}"
                + (": " + ", ".join(signals) if signals else "")
                + ". No new password or MFA prompt was needed, which is what a stolen session cookie looks like.",
                [home[0].event_id] + [e.event_id for e in moved], [ip],
                {"session_id": session, "signals": signals, "opened_from": home[0].ip},
            )


# ---------------------------------------------------------------- Microsoft Graph


@detection(
    "graph.mail_harvest", "Mail read in bulk through Microsoft Graph", "collection", (Source.GRAPH_ACTIVITY,),
    "Twenty or more Graph API calls that read mail within 15 minutes, from an address the user never uses or with a "
    "token minted on the attacker's infrastructure.",
)
def _graph_harvest(ctx: Context):
    calls = [e for e in ctx.by_source(Source.GRAPH_ACTIVITY) if e.user and e.success is not False
             and e.details.get("area") == "mail read"]
    for user, pairs in _pairs(_by_thief(ctx, calls)).items():
        address = {event.event_id: ip for event, ip in pairs}
        for window in _bursts([event for event, _ in pairs], timedelta(minutes=15), 20):
            hits = [(event, address[event.event_id]) for event in window]
            yield Finding(
                "graph.mail_harvest", "Mail read in bulk through Microsoft Graph", "high", "collection", user,
                window[0].timestamp,
                f"{len(window)} Graph calls read mail in {_minutes(window[0].timestamp, window[-1].timestamp)} minutes "
                f"{_from(ctx, hits)}. This access goes around Outlook.",
                [e.event_id for e in window][:200], _ips(hits),
                {"calls": len(window), "apps": sorted({str(e.details.get("app_id") or "?") for e in window})},
            )


@detection(
    "graph.directory_recon", "Directory listed through Microsoft Graph", "discovery", (Source.GRAPH_ACTIVITY,),
    "Five or more Graph calls that list users, groups, roles or apps within 15 minutes, from an intruder's address or "
    "token. It is how an attacker picks the next victim.",
)
def _graph_recon(ctx: Context):
    calls = [e for e in ctx.by_source(Source.GRAPH_ACTIVITY) if e.user and e.details.get("area") == "directory"
             and not e.details.get("mailbox")]
    for user, pairs in _pairs(_by_thief(ctx, calls)).items():
        for window in _bursts([event for event, _ in pairs], timedelta(minutes=15), 5)[:1]:
            hits = [p for p in pairs if p[0] in window]
            yield Finding(
                "graph.directory_recon", "Directory listed through Microsoft Graph", "medium", "discovery", user,
                window[0].timestamp,
                f"{len(window)} Graph calls listed {', '.join(sorted({str(e.details['path']).split('/')[1] for e in window}))} "
                f"{_from(ctx, hits)}.",
                [e.event_id for e in window][:50], _ips(hits), {"calls": len(window)},
            )


# ---------------------------------------------------------------- applications


def _app_signins(ctx: Context) -> dict[str, list[Event]]:
    found: dict[str, list[Event]] = defaultdict(list)
    for event in ctx.by_source(Source.ENTRA_SIGNIN):
        if event.details.get("signin_type") == "servicePrincipal" and event.success and event.ip:
            found[str(event.details.get("service_principal") or event.application or event.details.get("service_principal_id"))].append(event)
    return found


def _intruding(ctx: Context, events: list[Event]) -> list[Event]:
    """An app's sign-ins from a network it had not used in at least three earlier days of history."""
    strange, days_on, seen = [], defaultdict(set), set()
    for event in sorted(events, key=lambda e: e.timestamp):
        info = ctx.baseline.enricher.info(event.ip)
        network = f"AS{info.asn}" if info and info.asn else event.ip
        known = {n for n, days in days_on.items() if days - {event.timestamp.date()}}
        if len(seen - {event.timestamp.date()}) >= 3 and network not in known:
            strange.append(event)
            continue  # an intruder's visits never teach what is normal
        days_on[network].add(event.timestamp.date())
        seen.add(event.timestamp.date())
    return strange


@detection(
    "app.signin_new_network", "An application signed in from a network it never uses", "initial_access",
    (Source.ENTRA_SIGNIN,),
    "A service principal (an app signing in as itself, with its own secret) with days of steady history signs in from "
    "a network it has never used. Attackers use leaked app secrets this way: no user, no password and no MFA is "
    "involved. Needs the service principal sign-in log.",
)
def _app_signin(ctx: Context):
    for name, events in _app_signins(ctx).items():
        for ip, strange in _group(_intruding(ctx, events), lambda e: e.ip).items():
            info = ctx.baseline.enricher.info(ip)
            resources = sorted({str(e.details.get("resource") or "?") for e in strange})
            usual = Counter(e.ip for e in events if e not in strange).most_common(1)[0][0]
            yield Finding(
                "app.signin_new_network", "An application signed in from a network it never uses", "high", "initial_access",
                f"app:{name}", strange[0].timestamp,
                f"'{name}' signed in {len(strange)} time(s) from {_ip_label(ctx, ip)} to {', '.join(resources)}. It normally "
                f"runs from {_ip_label(ctx, usual)}. Someone else may hold its secret.",
                [e.event_id for e in strange][:50], [ip],
                {"app": name, "app_id": strange[0].details.get("app_id"),
                 "service_principal_id": strange[0].details.get("service_principal_id"), "resources": resources,
                 "hosting": bool(info and info.hosting)},
            )


@detection(
    "app.mailbox_sweep", "An application read several people's mailboxes", "collection",
    (Source.ENTRA_SIGNIN, Source.GRAPH_ACTIVITY),
    "After an application signed in from a network it never uses, its Graph calls from there read two or more "
    "people's mail.",
)
def _app_sweep(ctx: Context):
    owners = {}
    for name, events in _app_signins(ctx).items():
        for event in _intruding(ctx, events):
            owners[(str(event.details.get("service_principal_id") or "").lower(), event.ip)] = name
    calls = [e for e in ctx.by_source(Source.GRAPH_ACTIVITY) if e.success is not False and e.details.get("mailbox")
             and e.details.get("area") == "mail read"]
    for key, events in _group(calls, lambda e: (str(e.details.get("service_principal_id") or "").lower(), e.ip)).items():
        boxes = sorted({str(e.details["mailbox"]) for e in events})
        if key not in owners or len(boxes) < 2:
            continue
        yield Finding(
            "app.mailbox_sweep", "An application read several people's mailboxes", "high", "collection",
            f"app:{owners[key]}", events[0].timestamp,
            f"'{owners[key]}' read mail in {len(boxes)} mailboxes from {_ip_label(ctx, key[1])}: {', '.join(boxes[:6])}"
            + (f" and {len(boxes) - 6} more" if len(boxes) > 6 else "") + ".",
            [e.event_id for e in events][:200], [key[1]], {"mailboxes": boxes[:500], "calls": len(events)},
        )


# ---------------------------------------------------------------- inside the mailbox


@detection(
    "mail.mass_send", "A burst of mail sent from a stolen mailbox", "lateral_movement", (Source.UNIFIED_AUDIT_LOG,),
    "Twenty or more messages sent within an hour from an address the user never uses. One taken mailbox is used to "
    "phish everyone who trusts it.",
)
def _mass_send(ctx: Context):
    sends = [e for e in ctx.by_source(Source.UNIFIED_AUDIT_LOG) if e.operation in SENDS]
    for user, pairs in _pairs(_by_thief(ctx, sends)).items():
        for window in _bursts([event for event, _ in pairs], timedelta(minutes=60), 20):
            hits = [p for p in pairs if p[0] in window]
            subject, count = Counter(_subject(e) for e in window).most_common(1)[0]
            yield Finding(
                "mail.mass_send", "A burst of mail sent from a stolen mailbox", "high", "lateral_movement", user,
                window[0].timestamp,
                f"{len(window)} messages sent in {_minutes(window[0].timestamp, window[-1].timestamp)} minutes {_from(ctx, hits)}"
                + (f", {count} of them titled '{subject[:80]}'" if subject else "")
                + ". Everyone who received one may have opened it because it came from a colleague or partner.",
                [e.event_id for e in window][:200], _ips(hits), {"messages": len(window), "subject": subject},
            )


@detection(
    "mail.cover_up", "Replies, bounces or sent mail deleted to hide the attack", "defense_evasion",
    (Source.UNIFIED_AUDIT_LOG,),
    "Three or more messages deleted from an address the user never uses. High when they are bounces, automatic "
    "replies, payroll notices or answers to mail sent from that same access.",
)
def _cover_up(ctx: Context):
    audit = ctx.by_source(Source.UNIFIED_AUDIT_LOG)
    sent = defaultdict(set)
    for event, _ in _by_thief(ctx, [e for e in audit if e.operation in SENDS]):
        sent[event.user].add(_REPLY.sub("", _subject(event)).strip().lower())
    for user, pairs in _pairs(_by_thief(ctx, [e for e in audit if e.operation in DELETES])).items():
        subjects = [s for event, _ in pairs for s in (_affected(event) or [""])]
        if len(subjects) < 3:
            continue
        bounces = sum(bool(_BOUNCE.search(s)) for s in subjects)
        answers = sum(_REPLY.sub("", s).strip().lower() in sent[user] - {""} for s in subjects)
        payroll = sum(bool(_PAYROLL.search(s)) for s in subjects)
        reasons = [text for count, text in (
            (bounces, f"{bounces} bounce(s) or automatic replies"),
            (answers, f"{answers} copies of or answers to the attacker's own mail"),
            (payroll, f"{payroll} payroll notice(s)")) if count]
        yield Finding(
            "mail.cover_up", "Replies, bounces or sent mail deleted to hide the attack", "high" if reasons else "medium",
            "defense_evasion", user, pairs[0][0].timestamp,
            f"{len(subjects)} message(s) deleted {_from(ctx, pairs)}" + (": " + ", ".join(reasons) if reasons else "")
            + ". The user never saw them. Recover them from Recoverable Items before they expire.",
            [event.event_id for event, _ in pairs][:200], _ips(pairs),
            {"deleted": len(subjects), "bounces": bounces, "answers": answers, "payroll": payroll,
             "subjects": sorted({s for s in subjects if s})[:10]},
        )


@detection(
    "mail.payroll_change", "Payroll change requested from a stolen mailbox", "impact", (Source.UNIFIED_AUDIT_LOG,),
    "Mail about direct deposit or payroll details sent from an address the user never uses. The next salary goes to "
    "the attacker.",
)
def _payroll_change(ctx: Context):
    sends = [e for e in ctx.by_source(Source.UNIFIED_AUDIT_LOG) if e.operation in SENDS and _PAYROLL.search(_subject(e))]
    for user, pairs in _pairs(_by_thief(ctx, sends)).items():
        subjects = sorted({_subject(event) for event, _ in pairs})
        yield Finding(
            "mail.payroll_change", "Payroll change requested from a stolen mailbox", "high", "impact", user,
            pairs[0][0].timestamp,
            f"{len(pairs)} message(s) about pay sent {_from(ctx, pairs)}: '{subjects[0][:80]}'. Tell payroll to undo any "
            "change to this person's bank details before the next pay run.",
            [event.event_id for event, _ in pairs], _ips(pairs), {"subjects": subjects[:10]},
        )


@detection(
    "copilot.recon", "Copilot used from the attacker's access", "collection", (Source.UNIFIED_AUDIT_LOG,),
    "Microsoft 365 Copilot asked questions from an address the user never uses, or with a stolen token. Copilot "
    "answers from everything the account can read, so one question can replace hours of searching.",
)
def _copilot(ctx: Context):
    asks = [e for e in ctx.by_source(Source.UNIFIED_AUDIT_LOG) if e.operation == "CopilotInteraction"]
    for user, pairs in _pairs(_by_thief(ctx, asks)).items():
        opened = []
        for event, _ in pairs:
            resources = _obj(event.details.get("copilotEventData")).get("AccessedResources")
            opened += [str(_obj(r).get("Name") or _obj(r).get("SiteUrl") or "?") for r in resources] if isinstance(resources, list) else []
        names = sorted(set(opened))
        yield Finding(
            "copilot.recon", "Copilot used from the attacker's access", "high" if names else "medium", "collection", user,
            pairs[0][0].timestamp,
            f"{len(pairs)} Copilot question(s) asked {_from(ctx, pairs)}"
            + (f". To answer, Copilot opened {len(names)} item(s): {', '.join(names[:5])}" + (" and more" if len(names) > 5 else "")
               if names else "") + ". The audit log records what was opened, not the question's text.",
            [event.event_id for event, _ in pairs][:100], _ips(pairs), {"questions": len(pairs), "opened": names[:200]},
        )


# ---------------------------------------------------------------- mail that only looks internal


@detection(
    "mail.direct_send_spoof", "Mail that looks internal but came from outside", "initial_access",
    (Source.MESSAGE_TRACE, Source.ENTRA_SIGNIN),
    "A message from one of your own addresses that entered from an address nobody in the tenant uses. Microsoft 365's "
    "Direct Send accepts such mail with no account at all. Low, because nobody's account is taken, and because a "
    "service that sends as you (a scanner, a CRM) looks the same.",
)
def _direct_send(ctx: Context):
    known = {e.ip for e in ctx.events if e.ip and e.source is not Source.MESSAGE_TRACE}
    rows = [e for e in ctx.by_source(Source.MESSAGE_TRACE)
            if e.user and not ctx.is_external(e.user) and e.details.get("from_ip") and e.details["from_ip"] not in known
            and all(not ctx.is_external(r["address"]) for r in e.details.get("recipients", []))]
    for (ip, subject), events in _group(rows, lambda e: (e.details["from_ip"], e.details.get("subject") or "")).items():
        to = sorted({r["address"] for e in events for r in e.details.get("recipients", [])})
        selfs = sum(r["address"] == e.user for e in events for r in e.details.get("recipients", []))
        yield Finding(
            "mail.direct_send_spoof", "Mail that looks internal but came from outside", "low", "initial_access", events[0].user,
            events[0].timestamp,
            f"{len(to)} colleague(s) got '{subject[:80]}' that claims to be from your own domain"
            + (", addressed from the recipients themselves" if selfs == len(events) else "")
            + f". It entered from {_ip_label(ctx, ip)}, which nobody in the tenant signs in from.",
            [e.event_id for e in events][:100], [], {"from_ip": ip, "subject": subject, "recipients": to[:200], "self_addressed": selfs},
        )
