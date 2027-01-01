"""The detection pack: deterministic checks for M365 business email compromise.

Every detection is a plain function with declared metadata. The pack version
is the SHA-256 of the files that hold them, so a report always names the exact logic that
produced it, and any change to a check changes that identity.

Detections cite events, they never summarize them away: each finding carries
the event IDs it rests on, and those resolve to file, line and record hash.
"""

from __future__ import annotations

import hashlib
import re
from importlib import resources
from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from casezero import click
from casezero.baseline import Baseline, is_scripted, ua_family
from casezero.model import SIGNIN_SOURCES, Event, Source, platform_of, platforms_of
from casezero.safe_text import _AI_TRIGGER, ai_directed, hidden_characters, mixed_script, one_line, spotlight


def _obj(value: Any) -> dict:
    """A nested field as a mapping. Logs can carry a string or a list where an object belongs; treat it as empty."""
    return value if isinstance(value, dict) else {}


PACK_FILES = ("detections.py", "click.py", "campaign.py")


def _pack_source() -> bytes:
    # importlib.resources reads this file from a folder, a wheel or a zipapp alike.
    try:
        root = resources.files("casezero")
        return b"".join(root.joinpath(name).read_bytes() for name in PACK_FILES)
    except (FileNotFoundError, OSError, TypeError):
        return b"".join(Path(__file__).with_name(name).read_bytes() for name in PACK_FILES)


PACK_VERSION = hashlib.sha256(_pack_source()).hexdigest()

SEVERITY_ORDER = {"high": 3, "medium": 2, "low": 1, "info": 0}
PHASES = (
    "reconnaissance", "resource_development", "initial_access", "execution", "persistence", "privilege_escalation",
    "defense_evasion", "credential_access", "discovery", "lateral_movement", "collection", "command_and_control",
    "exfiltration", "impact",
)


@dataclass(frozen=True)
class Detection:
    id: str
    title: str
    phase: str
    needs: tuple[Source, ...]
    run: Callable[["Context"], Iterable["Finding"]]
    description: str


@dataclass
class Finding:
    detection: str
    title: str
    severity: str
    phase: str
    user: str | None
    timestamp: datetime
    summary: str
    evidence: list[str]
    ips: list[str] = field(default_factory=list)
    facts: dict[str, Any] = field(default_factory=dict)

    def to_json(self) -> dict[str, Any]:
        return {
            "detection": self.detection,
            "title": self.title,
            "severity": self.severity,
            "phase": self.phase,
            "user": self.user,
            "timestamp": self.timestamp.isoformat().replace("+00:00", "Z"),
            "summary": self.summary,
            "evidence": self.evidence,
            "ips": self.ips,
            "facts": self.facts,
        }


@dataclass
class Context:
    events: list[Event]
    baseline: Baseline
    tenant_domains: set[str]

    def by_source(self, source: Source) -> list[Event]:
        return [event for event in self.events if event.source is source]

    def signins(self) -> list[Event]:
        """Sign-in records from every identity platform in the evidence."""
        return [event for event in self.events if event.source in SIGNIN_SOURCES and event.operation == "SignIn"]

    def is_external(self, address: str | None) -> bool:
        if not address:
            return False
        domain = address.lower().removeprefix("smtp:").rsplit("@", 1)[-1].strip(" >\"'")
        return bool(domain) and domain not in self.tenant_domains


DETECTIONS: list[Detection] = []


def detection(id: str, title: str, phase: str, needs: tuple[Source, ...], description: str):
    def register(func: Callable[[Context], Iterable[Finding]]):
        DETECTIONS.append(Detection(id, title, phase, needs, func, description))
        return func

    return register


def _ip_label(ctx: Context, ip: str | None) -> str:
    info = ctx.baseline.enricher.info(ip)
    return info.label() if info else (ip or "unknown IP")


def _successful_signins(ctx: Context) -> list[Event]:
    """Successful sign-ins by people. An application signing in as itself has its own check (app.signin_new_network)."""
    return [event for event in ctx.signins() if event.success and event.details.get("signin_type") != "servicePrincipal"]


# ------------------------------------------------------------ initial access


@detection(
    "signin.unfamiliar_infrastructure", "Sign-in from unfamiliar hosting or VPN infrastructure", "initial_access",
    (Source.ENTRA_SIGNIN,),
    "Successful sign-in from a cloud, VPS or VPN network that is not part of this user's normal.",
)
def _signin_hosting(ctx: Context):
    for (user, ip), events in _group(_successful_signins(ctx), lambda e: (e.user, e.ip)).items():
        info = ctx.baseline.enricher.info(ip)
        if not info or not info.hosting or ctx.baseline.familiar_source(user, ip):
            continue
        first = events[0]
        own_device = all(ctx.baseline.known_device(e) for e in events)
        yield Finding(
            "signin.unfamiliar_infrastructure", "Sign-in from unfamiliar hosting or VPN infrastructure",
            "low" if own_device else "high", "initial_access", user, first.timestamp,
            f"{len(events)} successful sign-in(s) from {info.label()}, which this user has not used before"
            + (", all from the user's own registered device (a VPN or travel network, unless that device is compromised)."
               if own_device else "."),
            [event.event_id for event in events], [ip],
            {"asn": info.asn, "org": info.org, "country": info.country, "apps": sorted({e.application or "?" for e in events}),
             # MFA already done, on a network and device the user never used: the session came from somewhere else.
             "token_replay": not own_device and (first.details.get("mfa_method") or "").lower() == "previously satisfied"},
        )


@detection(
    "signin.scripted_client", "Sign-in by a scripted HTTP client", "initial_access", (Source.ENTRA_SIGNIN,),
    "Successful sign-in whose user agent is an HTTP library (axios, python-requests, Go). "
    "Phishing kits that relay a victim's MFA (adversary-in-the-middle) commonly show this.",
)
def _signin_scripted(ctx: Context):
    for (user, ip, ua), events in _group(
        [e for e in _successful_signins(ctx) if is_scripted(e.user_agent)], lambda e: (e.user, e.ip, e.user_agent)
    ).items():
        if ctx.baseline.established(user, "ua_family", ua_family(ua)):
            continue
        first = events[0]
        replayed = any((e.details.get("mfa_method") or "").lower() == "previously satisfied" for e in events)
        yield Finding(
            "signin.scripted_client", "Sign-in by a scripted HTTP client", "high", "initial_access", user,
            first.timestamp,
            f"{len(events)} successful sign-in(s) with user agent '{ua}' from {_ip_label(ctx, ip)}"
            + (", MFA satisfied by an existing token (session replay)." if replayed else "."),
            [event.event_id for event in events], [ip] if ip else [],
            {"user_agent": ua, "token_replay": replayed, "apps": sorted({e.application or "?" for e in events})},
        )


@detection(
    "signin.mfa_fatigue", "MFA push fatigue followed by success", "initial_access", (Source.ENTRA_SIGNIN,),
    "Five or more MFA failures or timeouts within 30 minutes, then a successful sign-in from the same IP.",
)
def _mfa_fatigue(ctx: Context):
    mfa_errors = {500121, 50074, 50076, 50158}
    for (user, ip), events in _group(ctx.signins(), lambda e: (e.user, e.ip)).items():
        failures: list[Event] = []
        for event in events:
            if event.success is False and event.details.get("error_code") in mfa_errors:
                failures = [f for f in failures if event.timestamp - f.timestamp <= timedelta(minutes=30)] + [event]
            elif event.success and len(failures) >= 5 and event.timestamp - failures[0].timestamp <= timedelta(minutes=45):
                yield Finding(
                    "signin.mfa_fatigue", "MFA push fatigue followed by success", "high", "initial_access", user,
                    event.timestamp,
                    f"{len(failures)} MFA prompts failed in {_minutes(failures[0].timestamp, failures[-1].timestamp)} "
                    f"minutes from {_ip_label(ctx, ip)}, then the user approved one.",
                    [f.event_id for f in failures] + [event.event_id], [ip] if ip else [],
                    {"failed_prompts": len(failures), "approved_with": event.details.get("mfa_method")},
                )
                failures = []


@detection(
    "signin.new_country", "Sign-in from a new country", "initial_access", (Source.ENTRA_SIGNIN,),
    "Successful sign-in from a country this user and tenant have not used. Medium when the device and app "
    "are also new; low when the user's own device or client is recognized (likely travel), or when the log "
    "carries no device or client at all (Google's login audit), so travel can't be told apart.",
)
def _new_country(ctx: Context):
    for (user, country), events in _group(
        [e for e in _successful_signins(ctx) if e.country], lambda e: (e.user, e.country)
    ).items():
        if ctx.baseline.established(user, "country", country, events[0].timestamp):
            continue
        hosting = any((ctx.baseline.enricher.info(e.ip) or None) and ctx.baseline.enricher.info(e.ip).hosting for e in events)
        if hosting:
            continue  # already reported by signin.unfamiliar_infrastructure
        known_device = any(
            ctx.baseline.established(user, "device", e.details.get("device_id"))
            or ctx.baseline.established(user, "ua_family", ua_family(e.user_agent))
            for e in events
        )
        blind = not any(e.details.get("device_id") or e.user_agent for e in events)
        first = events[0]
        yield Finding(
            "signin.new_country", "Sign-in from a new country", "low" if known_device or blind else "medium",
            "initial_access", user, first.timestamp,
            f"{len(events)} successful sign-in(s) from {country} via {_ip_label(ctx, first.ip)}"
            + (" using the user's usual device or client, consistent with travel." if known_device else
               ". The log names no device or client, so this may be travel." if blind else
               " from a device and client this user has not used."),
            [event.event_id for event in events], sorted({e.ip for e in events if e.ip}),
            {"country": country, "known_device": known_device},
        )


@detection(
    "signin.legacy_auth", "Successful legacy authentication", "initial_access", (Source.ENTRA_SIGNIN,),
    "IMAP, POP, SMTP AUTH, ActiveSync or other legacy protocols cannot enforce MFA.",
)
def _legacy_auth(ctx: Context):
    legacy = re.compile(r"imap|pop3?|smtp|exchange activesync|other clients|exchange web services|autodiscover|mapi", re.I)
    for (user, ip), events in _group(
        [e for e in _successful_signins(ctx) if legacy.search(e.details.get("client_app") or "")], lambda e: (e.user, e.ip)
    ).items():
        if ctx.baseline.familiar_source(user, ip):
            continue
        yield Finding(
            "signin.legacy_auth", "Successful legacy authentication", "medium", "initial_access", user,
            events[0].timestamp,
            f"{len(events)} successful legacy-protocol sign-in(s) ({events[0].details.get('client_app')}) "
            f"from {_ip_label(ctx, ip)}. Legacy protocols bypass MFA.",
            [e.event_id for e in events], [ip] if ip else [], {"client_app": events[0].details.get("client_app")},
        )


@detection(
    "signin.device_code_phish", "Device code sign-in from an unfamiliar source", "initial_access", (Source.ENTRA_SIGNIN,),
    "Successful sign-in through the OAuth device code flow from an IP this user has not used. In device code "
    "phishing the victim types the attacker's code at microsoft.com/devicelogin and completes MFA for them.",
)
def _device_code(ctx: Context):
    def is_device_code(event: Event) -> bool:
        protocol = (event.details.get("auth_protocol") or "").lower().replace(" ", "")
        transfer = (event.details.get("transfer_method") or "").lower().replace(" ", "")
        return protocol == "devicecode" or transfer == "devicecodeflow"

    for (user, ip), events in _group([e for e in _successful_signins(ctx) if is_device_code(e)], lambda e: (e.user, e.ip)).items():
        if ctx.baseline.familiar_source(user, ip):
            continue
        first = events[0]
        yield Finding(
            "signin.device_code_phish", "Device code sign-in from an unfamiliar source", "high", "initial_access", user,
            first.timestamp,
            f"{len(events)} successful device code sign-in(s) to {first.application or 'an app'} from {_ip_label(ctx, ip)}. "
            "The user completed MFA on their own device for a session that was issued to this IP.",
            [e.event_id for e in events], [ip] if ip else [],
            {"apps": sorted({e.application or "?" for e in events}), "app_ids": sorted({e.details.get("app_id") or "?" for e in events})},
        )


# Microsoft's own developer tools. They are trusted in every tenant, so signing in to one shows no consent prompt,
# which is what ConsentFix-style phishing relies on (Push Security, December 2025): the victim signs in to the
# Azure CLI on a real Microsoft page, then pastes the resulting localhost link, authorization code included, into
# the attacker's page. Few staff outside IT ever use these apps.
FIRST_PARTY_TOOLS = {
    "04b07795-8ddb-461a-bbee-02f9e1bf7b46": "Microsoft Azure CLI",
    "1950a258-227b-4e31-a9cf-717495945fc2": "Microsoft Azure PowerShell",
    "14d82eec-204b-4c2f-b7e8-296a70dab67e": "Microsoft Graph Command Line Tools",
    "de8bc8b5-d9f9-48b1-a8ad-b748da725064": "Graph Explorer",
    "872cd9fa-d31f-45e0-9eab-6e460a02d1f1": "Visual Studio",
    "aebc6443-996d-45c2-90f0-388ff96faa56": "Visual Studio Code",
}
_TOOL_NAMES = {name.lower(): app_id for app_id, name in FIRST_PARTY_TOOLS.items()}
TOOL_ROUTINE_DAYS = 3  # used on this many days from the user's own networks: it's their tool


def _tool_id(event: Event) -> str | None:
    app_id = (event.details.get("app_id") or "").lower()
    if app_id in FIRST_PARTY_TOOLS:
        return app_id
    return _TOOL_NAMES.get((event.application or "").lower())


@detection(
    "signin.first_party_tool_abuse", "Microsoft developer tool signed in, then its token used from elsewhere",
    "initial_access", (Source.ENTRA_SIGNIN,),
    "A user who does not use the Azure CLI, Azure PowerShell or a similar Microsoft developer tool signs in to it, "
    "and within a day the same app is used for that user from a network the user has never used. That is "
    "ConsentFix-style phishing: Microsoft's own apps need no consent, so the victim's pasted link hands the attacker "
    "a working token. High when the token moves; low for a first sign-in to such a tool that stays on the user's "
    "own network.",
)
def _first_party_tool(ctx: Context):
    tool_events = [e for e in ctx.events if e.success is not False and e.user and _tool_id(e)
                   and (e.source is Source.ENTRA_SIGNIN or e.source is Source.UNIFIED_AUDIT_LOG)]
    for (user, app_id), events in _group(tool_events, lambda e: (e.user, _tool_id(e))).items():
        own_days = {e.timestamp.date() for e in events
                    if e.source is Source.ENTRA_SIGNIN and ctx.baseline.familiar_source(user, e.ip, e.timestamp)}
        if len(own_days) >= TOOL_ROUTINE_DAYS:
            continue  # an IT admin or developer for whom this is daily work
        signins = [e for e in events if e.source is Source.ENTRA_SIGNIN]
        if not signins:
            continue
        start = next((e for e in signins if e.details.get("interactive") is not False), signins[0])
        moved = [e for e in events if e.timestamp >= start.timestamp and e.timestamp - start.timestamp <= timedelta(hours=24)
                 and e.ip and e.ip != start.ip and not ctx.baseline.familiar_source(user, e.ip, e.timestamp)
                 and not ctx.baseline.routine(user, e.ip)]
        name = FIRST_PARTY_TOOLS[app_id]
        own = ctx.baseline.familiar_source(user, start.ip, start.timestamp)
        if not moved:
            yield Finding(
                "signin.first_party_tool_abuse", "Microsoft developer tool signed in, then its token used from elsewhere",
                "low", "initial_access", user, start.timestamp,
                f"First sign-in to {name} in these logs, from {_ip_label(ctx, start.ip)}. Its token was not seen in use "
                "from anywhere else. Ask the user whether they meant to; few people outside IT use this app.",
                [start.event_id], [], {"app": name, "app_id": app_id, "moved": False},
            )
            continue
        ips = sorted({e.ip for e in moved if e.ip})
        sessions = {e.details.get("session_id") for e in moved if e.details.get("session_id")}
        linked = bool(start.details.get("session_id")) and start.details.get("session_id") in sessions
        minutes = _minutes(start.timestamp, moved[0].timestamp)
        yield Finding(
            "signin.first_party_tool_abuse", "Microsoft developer tool signed in, then its token used from elsewhere",
            "high", "initial_access", user, start.timestamp,
            f"The user signed in to {name}, an app they don't otherwise use, "
            + ("from their usual network" if own else f"from {_ip_label(ctx, start.ip)}")
            + f", and {minutes} minute(s) later the same app acted for them from "
            + ", ".join(_ip_label(ctx, ip) for ip in ips[:3])
            + (" in the same session" if linked else "") + f" ({len(moved)} record(s)). "
            "Microsoft's own apps skip the consent prompt, so a pasted sign-in link is enough to hand over the token "
            "(ConsentFix). Revoke the user's sessions; a password reset alone leaves the refresh token working.",
            [start.event_id] + [e.event_id for e in moved[:40]], ips,
            {"app": name, "app_id": app_id, "moved": True, "authorized_from": start.ip, "session_linked": linked,
             "records_elsewhere": len(moved)},
        )


_ADMIN_RESET = re.compile(r"^reset user password$|reset password \(by admin\)|admin deleted security info|"
                          r"admin deleted all security info|delete user authentication method|"
                          r"admin (reset|required) (re-?register|mfa)|reset user strongauthentication", re.I)


def _targets_of(event: Event) -> list[str]:
    return [t["upn"] for t in event.details.get("targets") or [] if isinstance(t, dict) and t.get("upn")]


@detection(
    "identity.helpdesk_reset_takeover", "Help desk reset, then the account used from a new place", "initial_access",
    (Source.ENTRA_AUDIT, Source.ENTRA_SIGNIN),
    "An administrator resets a user's password or removes their MFA, and within a day that account signs in, or "
    "registers a new MFA method, from a network the user has never used. That is help desk social engineering "
    "(the pattern behind Scattered Spider and the 2025 retail breaches): the caller impersonates the employee, and "
    "the reset hands them the account.",
)
def _helpdesk_reset(ctx: Context):
    resets = [e for e in ctx.by_source(Source.ENTRA_AUDIT) if _ADMIN_RESET.search(e.operation) and e.success is not False]
    signins = _group(_successful_signins(ctx), lambda e: e.user)
    registrations = _group([e for e in ctx.by_source(Source.ENTRA_AUDIT) if _SECURITY_INFO_ADDED.search(e.operation)],
                           lambda e: e.user)
    by_target: dict[str, list[Event]] = defaultdict(list)
    for event in resets:
        for target in _targets_of(event):
            if target != event.user:
                by_target[target].append(event)
    for target, mine in by_target.items():
        mine.sort(key=lambda e: e.timestamp)
        first_reset, last_reset = mine[0], mine[-1]
        admin_ips = {e.ip for e in mine if e.ip}

        def after(event: Event) -> bool:
            return (timedelta(0) <= event.timestamp - last_reset.timestamp <= timedelta(hours=24)
                    and bool(event.ip) and event.ip not in admin_ips
                    and not ctx.baseline.familiar_source(target, event.ip, first_reset.timestamp)
                    and not ctx.baseline.routine(target, event.ip))

        used = [e for e in signins.get(target, []) + registrations.get(target, []) if after(e)]
        if not used:
            continue
        used.sort(key=lambda e: e.timestamp)
        ips = sorted({e.ip for e in used if e.ip})
        registered = [e for e in used if e.source is Source.ENTRA_AUDIT]
        operations = ", ".join(dict.fromkeys(e.operation for e in mine))
        yield Finding(
            "identity.helpdesk_reset_takeover", "Help desk reset, then the account used from a new place", "high",
            "initial_access", target, first_reset.timestamp,
            f"{first_reset.user or 'An administrator'} ran '{operations}' on this account at {first_reset.timestamp:%H:%M}Z; "
            f"{_minutes(last_reset.timestamp, used[0].timestamp)} minute(s) later it was used from "
            + ", ".join(_ip_label(ctx, ip) for ip in ips[:3]) + ", which the user has never used"
            + (", and a new MFA method was registered from there." if registered else ".")
            + " Check with the help desk who asked for the reset and how the caller was verified.",
            [e.event_id for e in mine] + [e.event_id for e in used[:20]], ips,
            {"admin": first_reset.user, "operations": operations, "mfa_registered": bool(registered)},
        )


# Names a fake help desk gives itself in an external Teams chat: Storm-1811, 3AM and other ransomware crews open
# a one-to-one chat from their own tenant, often after flooding the victim with spam, and offer to "fix" it.
_HELPDESK_NAME = re.compile(
    r"help\s*-?\s*desk|service\s*-?\s*desk|it\s*-?\s*(support|admin|team|department|security)|tech(nical)?\s*support|"
    r"support\s*team|security\s*(team|desk|operations)|microsoft\s*(security|support|365|teams|account)|"
    r"office\s*365\s*(support|admin)|account\s*(security|team)|spam\s*(team|filter)", re.I)


def _members(event: Event) -> list[dict[str, Any]]:
    members = event.details.get("members")
    return [m for m in members if isinstance(m, dict)] if isinstance(members, list) else []


@detection(
    "teams.external_helpdesk_chat", "Teams chat from another organization posing as the help desk", "initial_access",
    (Source.UNIFIED_AUDIT_LOG,),
    "A Microsoft Teams chat that includes someone from another tenant whose name or address claims to be IT support, "
    "the help desk or Microsoft. Real help desks don't call from outside the organization. Medium on its own: it is "
    "the lure, and the person may not have answered.",
)
def _teams_helpdesk(ctx: Context):
    chats = [e for e in ctx.by_source(Source.UNIFIED_AUDIT_LOG)
             if (e.details.get("workload") or "").lower() == "microsoftteams"
             and e.operation in ("ChatCreated", "MessageSent", "MemberAdded", "MessageCreatedHasLink")]
    hits: dict[str, list[tuple[Event, str]]] = defaultdict(list)
    for event in chats:
        info = event.details.get("participantInfo")
        foreign = isinstance(info, dict) and info.get("HasForeignTenantUsers") is True
        members = _members(event)
        outsiders = [m for m in members if ctx.is_external(str(m.get("UPN") or ""))]
        if event.user and ctx.is_external(event.user) and not any(m.get("UPN") == event.user for m in outsiders):
            outsiders.append({"UPN": event.user, "DisplayName": ""})
        if not (foreign or outsiders):
            continue
        claimed = next((f"{m.get('DisplayName') or ''} <{m.get('UPN') or ''}>".strip() for m in outsiders
                        if _HELPDESK_NAME.search(f"{m.get('DisplayName') or ''} {str(m.get('UPN') or '').split('@')[0]}")),
                       None)
        chat_name = str(event.details.get("chatName") or "")
        if claimed is None and _HELPDESK_NAME.search(chat_name) and (foreign or outsiders):
            claimed = f"chat named '{one_line(chat_name)[:80]}'"
        if claimed is None:
            continue
        insiders = {str(m.get("UPN")).lower() for m in members if m.get("UPN") and not ctx.is_external(str(m["UPN"]))}
        if event.user and not ctx.is_external(event.user):
            insiders.add(event.user)
        for user in insiders:
            hits[user].append((event, claimed))
    for user, found in hits.items():
        found.sort(key=lambda pair: pair[0].timestamp)
        first, claimed = found[0]
        one_on_one = any(str(e.details.get("communicationType") or "").lower() == "oneonone" for e, _ in found)
        yield Finding(
            "teams.external_helpdesk_chat", "Teams chat from another organization posing as the help desk", "medium",
            "initial_access", user, first.timestamp,
            f"{len(found)} Teams record(s) from {one_line(claimed)[:120]}, an account in another organization"
            + (", in a one-to-one chat" if one_on_one else "") + ". Ask the user what they were asked to do: approve a "
            "sign-in, install remote support software, or read out a code.",
            [e.event_id for e, _ in found[:20]], sorted({e.ip for e, _ in found if e.ip}),
            {"claimed": claimed, "one_on_one": one_on_one},
        )


@detection(
    "signin.spray_success", "Password spray followed by a successful sign-in", "initial_access", (Source.ENTRA_SIGNIN,),
    "One IP fails to sign in to five or more different accounts within an hour, then signs in successfully to "
    "one of them within a day. Severity is high when that IP is unfamiliar to the account that fell.",
)
def _spray_success(ctx: Context):
    password_errors = {50126, 50053, 50055, 50056}
    signins = ctx.signins()
    for ip, events in _group([e for e in signins if e.ip], lambda e: e.ip).items():
        failures = [e for e in events if e.success is False
                    and (e.details.get("error_code") in password_errors or e.source is Source.GOOGLE_LOGIN)]
        if len({e.user for e in failures}) < 5:
            continue
        burst: list[Event] = []
        for window in _bursts(failures, timedelta(minutes=60), 5):
            if len({e.user for e in window}) >= 5:
                burst = window
                break
        if not burst:
            continue
        targeted = sorted({e.user for e in burst if e.user})
        start, end = burst[0].timestamp, burst[-1].timestamp
        wins = [e for e in events if e.success and e.user in targeted and start <= e.timestamp <= end + timedelta(hours=24)]
        for user, user_wins in _group(wins, lambda e: e.user).items():
            if ctx.baseline.familiar_source(user, ip):
                continue
            tried = [e for e in burst if e.user == user]
            yield Finding(
                "signin.spray_success", "Password spray followed by a successful sign-in", "high", "initial_access", user,
                user_wins[0].timestamp,
                f"{_ip_label(ctx, ip)} failed to sign in to {len(targeted)} accounts in "
                f"{_minutes(start, end)} minutes, then signed in to this one"
                + (f" with {user_wins[0].details.get('auth_requirement')}." if user_wins[0].details.get("auth_requirement") else "."),
                [e.event_id for e in tried][:5] + [e.event_id for e in user_wins], [ip],
                {"accounts_targeted": len(targeted), "single_factor": (user_wins[0].details.get("auth_requirement") or "").lower() == "singlefactorauthentication"},
            )


# ---------------------------------------------------------------- persistence

_HIDING_FOLDERS = re.compile(r"^(rss feeds|rss subscriptions|conversation history|archive|junk email|deleted items|notes)$", re.I)
_FRAUD_WORDS = re.compile(r"invoice|payment|wire|bank|remit|ach|transfer|payroll|w-?2|swift|iban|statement|direct deposit|pay ?slip|salary", re.I)
_PAYROLL_SENDERS = re.compile(r"workday|adp\.|gusto|paychex|paylocity|bamboohr|payroll|ukg|dayforce|deel\.", re.I)


# Parameters that name a rule or say what it does. A rule with nothing else matches every message.
_RULE_ACTIONS_ONLY = {"name", "identity", "mailbox", "movetofolder", "deletemessage", "softdeletemessage", "markasread",
                      "stopprocessingrules", "alwaysdeleteoutlookrulesblob", "force", "priority", "enabled", "confirm"}


@detection(
    "mailbox.suspicious_inbox_rule", "Inbox rule that hides or diverts mail", "persistence",
    (Source.UNIFIED_AUDIT_LOG,),
    "Inbox rule that moves mail to a folder nobody reads (RSS Feeds, Conversation History, Archive), deletes it, "
    "forwards it externally, targets payment keywords, or has a meaningless name.",
)
def _inbox_rule(ctx: Context):
    operations = {"new-inboxrule", "set-inboxrule", "updateinboxrules"}
    for event in ctx.by_source(Source.UNIFIED_AUDIT_LOG):
        if event.operation.lower() not in operations:
            continue
        params = {str(k).lower(): str(v) for k, v in (event.details.get("parameters") or {}).items()}
        signals = []
        folder = params.get("movetofolder", "").strip("\\/ ").split("\\")[-1]
        if folder and _HIDING_FOLDERS.match(folder):
            signals.append(f"moves mail to '{folder}'")
        if params.get("deletemessage", "").lower() == "true" or params.get("softdeletemessage", "").lower() == "true":
            signals.append("deletes matching mail")
        for key in ("forwardto", "redirectto", "forwardasattachmentto"):
            targets = [t for t in re.split(r"[;,]", params.get(key, "")) if t.strip()]
            if any(ctx.is_external(t) for t in targets):
                signals.append(f"{key} external address")
        words = " ".join(params.get(k, "") for k in ("subjectcontainswords", "subjectorbodycontainswords", "bodycontainswords"))
        if _FRAUD_WORDS.search(words):
            signals.append(f"targets payment keywords ({words.strip()[:80]})")
        senders = " ".join(params.get(k, "") for k in ("from", "fromaddresscontainswords"))
        if _PAYROLL_SENDERS.search(senders):
            signals.append(f"targets mail from the payroll system ({senders.strip()[:80]})")
        conditions = [k for k in params if k not in _RULE_ACTIONS_ONLY]
        if not conditions and ("deletes matching mail" in signals or folder):
            signals.append("applies to every message that arrives")
        name = params.get("name", "")
        if name and len(re.sub(r"[\W_]", "", name)) <= 1:
            signals.append(f"meaningless rule name '{name}'")
        if params.get("markasread", "").lower() == "true" and signals:
            signals.append("marks mail as read")
        if not signals:
            continue
        novel_ip = event.ip and not ctx.baseline.familiar_source(event.user, event.ip)
        severity = "high" if len(signals) >= 2 or (folder and _HIDING_FOLDERS.match(folder)) else "medium"
        yield Finding(
            "mailbox.suspicious_inbox_rule", "Inbox rule that hides or diverts mail", severity, "persistence",
            event.user, event.timestamp,
            f"{event.operation} '{name or '?'}': " + "; ".join(signals)
            + (f". Created from {_ip_label(ctx, event.ip)}, which is unusual for this user." if novel_ip else "."),
            [event.event_id], [event.ip] if novel_ip and event.ip else [],
            {"rule_name": name, "signals": signals, "parameters": params},
        )


@detection(
    "mailbox.external_forwarding", "Mailbox forwarding to an external address", "persistence",
    (Source.UNIFIED_AUDIT_LOG,),
    "Set-Mailbox with ForwardingSmtpAddress or ForwardingAddress pointing outside the tenant.",
)
def _forwarding(ctx: Context):
    for event in ctx.by_source(Source.UNIFIED_AUDIT_LOG):
        if event.operation.lower() != "set-mailbox":
            continue
        params = {str(k).lower(): str(v) for k, v in (event.details.get("parameters") or {}).items()}
        target = params.get("forwardingsmtpaddress") or params.get("forwardingaddress")
        if not target or target.strip("$ ").lower() in ("null", "none", "") or not ctx.is_external(target):
            continue
        address = target.removeprefix("smtp:").removeprefix("SMTP:")
        yield Finding(
            "mailbox.external_forwarding", "Mailbox forwarding to an external address", "high", "persistence",
            event.user, event.timestamp,
            f"All mail for {params.get('identity', event.user)} is forwarded to {address}"
            + (" while keeping a copy in the mailbox, so the user won't notice." if params.get("delivertomailboxandforward", "").lower() == "true" else "."),
            [event.event_id], [event.ip] if event.ip and not ctx.baseline.familiar_source(event.user, event.ip) else [],
            {"forward_to": address},
        )


def _rule_origins(ctx: Context) -> dict[tuple[str | None, str], Event]:
    """The earliest logged creation or change of each inbox rule, by owner and rule name."""
    origins: dict[tuple[str | None, str], Event] = {}
    for event in ctx.by_source(Source.UNIFIED_AUDIT_LOG):
        if event.operation.lower() not in {"new-inboxrule", "set-inboxrule", "updateinboxrules"}:
            continue
        params = {str(k).lower(): str(v) for k, v in (event.details.get("parameters") or {}).items()}
        name = params.get("name", "").strip().lower()
        if name:
            origins.setdefault((event.user, name), event)
    return origins


@detection(
    "mailbox.rule_in_place", "Hiding or forwarding inbox rule still in place", "persistence", (Source.MAILBOX_STATE,),
    "An inbox rule in the current mailbox configuration that forwards outside the tenant, deletes or hides mail, or "
    "targets payment keywords. High when its creation is older than the logs, because nothing else would show it.",
)
def _rule_in_place(ctx: Context):
    origins = _rule_origins(ctx)
    for event in ctx.by_source(Source.MAILBOX_STATE):
        details = event.details
        if details.get("kind") != "inbox_rule" or details.get("enabled") is False:
            continue
        signals = []
        folder = (details.get("move_to_folder") or "").strip("\\/: ").replace("/", "\\").split("\\")[-1]
        if folder and _HIDING_FOLDERS.match(folder):
            signals.append(f"moves mail to '{folder}'")
        if details.get("delete"):
            signals.append("deletes matching mail")
        external = sorted({a for key in ("forward_to", "redirect_to", "forward_as_attachment_to")
                           for a in details.get(key, []) if ctx.is_external(a)})
        if external:
            signals.append("forwards to " + ", ".join(external[:3]))
        hit = _FRAUD_WORDS.search(details.get("words") or "") or re.search(
            r"(?:subject|body)[^.]*\b(" + _FRAUD_WORDS.pattern + r")", details.get("description") or "", re.I)
        if hit:
            signals.append(f"targets payment keywords ({(details.get('words') or hit.group(0)).strip()[:80]})")
        name = details.get("rule_name") or ""
        if name and len(re.sub(r"[\W_]", "", name)) <= 1:
            signals.append(f"meaningless rule name '{name}'")
        if details.get("mark_as_read") and signals:
            signals.append("marks mail as read")
        if not signals:
            continue
        origin = origins.get((event.user, name.strip().lower()))
        if origin:
            severity = "low"  # the logged creation is already its own finding; this confirms it is still active
            summary = (f"Rule '{name or '?'}' is still active at collection time: " + "; ".join(signals)
                       + f". It was created or changed in these logs ({origin.operation}).")
        else:
            severity = "high" if len(signals) >= 2 or external or (folder and _HIDING_FOLDERS.match(folder)) else "medium"
            summary = (f"Rule '{name or '?'}' is active on {event.user}: " + "; ".join(signals)
                       + ". Its creation is not in these logs, so it is older than the evidence. Find out when and "
                       "from where it was made, and treat the mailbox as compromised until you know.")
        evidence = [event.event_id] + ([origin.event_id] if origin else [])
        novel_ip = origin is not None and origin.ip and not ctx.baseline.familiar_source(origin.user, origin.ip)
        yield Finding(
            "mailbox.rule_in_place", "Hiding or forwarding inbox rule still in place", severity, "persistence",
            event.user, event.timestamp, summary, evidence, [origin.ip] if novel_ip and origin else [],
            {"rule_name": name, "signals": signals, "in_logs": origin is not None,
             "forward_to": external[0] if external else None, "forward_targets": external},
        )


@detection(
    "mailbox.forwarding_in_place", "Mailbox forwarding still in place", "persistence", (Source.MAILBOX_STATE,),
    "Mailbox-level forwarding to an address outside the tenant in the current configuration. High when it was set "
    "before the logs begin.",
)
def _forwarding_in_place(ctx: Context):
    logged = set()
    for event in ctx.by_source(Source.UNIFIED_AUDIT_LOG):
        if event.operation.lower() == "set-mailbox":
            params = {str(k).lower(): str(v) for k, v in (event.details.get("parameters") or {}).items()}
            target = (params.get("forwardingsmtpaddress") or params.get("forwardingaddress") or "").lower()
            logged.add(target.removeprefix("smtp:"))
    for event in ctx.by_source(Source.MAILBOX_STATE):
        if event.details.get("kind") != "mailbox_forwarding":
            continue
        external = [a for a in event.details.get("forward_to", []) if ctx.is_external(a)]
        if not external:
            continue
        in_logs = any(a in logged for a in external)
        keep = event.details.get("deliver_and_forward")
        yield Finding(
            "mailbox.forwarding_in_place", "Mailbox forwarding still in place", "low" if in_logs else "high",
            "persistence", event.user, event.timestamp,
            f"All mail for {event.user} is forwarded to {', '.join(external)}"
            + (" while keeping a copy, so the user won't notice" if keep else "")
            + (". The change is in these logs." if in_logs else
               ". The change is not in these logs, so it was made before the evidence begins."),
            [event.event_id], [], {"forward_to": external[0], "forward_targets": external, "in_logs": in_logs},
        )


@detection(
    "mailbox.permission_granted", "Mailbox access granted to another account", "persistence",
    (Source.UNIFIED_AUDIT_LOG,),
    "Full access, send-as or delegate permissions added to a mailbox.",
)
def _mailbox_permission(ctx: Context):
    operations = {"add-mailboxpermission", "add-recipientpermission", "add-mailboxfolderpermission", "addfolderpermissions"}
    for event in ctx.by_source(Source.UNIFIED_AUDIT_LOG):
        if event.operation.lower() not in operations:
            continue
        params = event.details.get("parameters") or {}
        novel, where = _actor_signal(ctx, event, at_the_time=True)
        yield Finding(
            "mailbox.permission_granted", "Mailbox access granted to another account", "medium" if novel else "low",
            "persistence", event.user, event.timestamp,
            f"{event.operation}: {params.get('User') or params.get('Trustee') or '?'} given "
            f"{params.get('AccessRights') or 'access'} on {params.get('Identity') or event.details.get('object_id') or '?'}"
            + (where if novel else ", from the granting account's usual network."),
            [event.event_id], [], {"parameters": params},
        )


@detection(
    "identity.mfa_method_added", "New MFA method registered", "persistence", (Source.ENTRA_AUDIT,),
    "A new authentication method lets an attacker come back after a password reset. High when it comes from "
    "an unfamiliar IP or follows a suspicious sign-in.",
)
def _mfa_method(ctx: Context):
    names = re.compile(r"registered security info|registered all required security info|user registered|"
                       r"admin registered security info|update user.*strongauthentication", re.I)
    for event in ctx.by_source(Source.ENTRA_AUDIT):
        if not names.search(event.operation):
            continue
        novel_ip = bool(event.ip) and not ctx.baseline.familiar_source(event.user, event.ip)
        method = _obj(event.details.get("additional")).get("Method")
        yield Finding(
            "identity.mfa_method_added", "New MFA method registered", "high" if novel_ip else "low", "persistence",
            event.user, event.timestamp,
            f"{event.operation}{f' ({method})' if method else ''}"
            + (f" from {_ip_label(ctx, event.ip)}, which is unusual for this user." if novel_ip else "."),
            [event.event_id], [event.ip] if novel_ip and event.ip else [], {"method": method, "novel_ip": novel_ip},
        )


_RISKY_SCOPES = re.compile(
    r"\b(mail\.read|mail\.readwrite|mail\.send|mailboxsettings\.readwrite|files\.read(write)?\.all|"
    r"full_access_as_user|ews\.accessasuser\.all|sites\.read(write)?\.all|directory\.readwrite\.all)\b", re.I
)


@detection(
    "identity.oauth_consent", "User consented to an app that can read mail or files", "persistence",
    (Source.ENTRA_AUDIT,),
    "Illicit consent grant: a user approves a third-party app with mail or file scopes. The app keeps access "
    "after password resets and needs no further sign-in.",
)
def _oauth_consent(ctx: Context):
    for event in ctx.by_source(Source.ENTRA_AUDIT):
        if event.operation.lower() != "consent to application":
            continue
        scopes, app, admin = "", None, False
        for target in event.details.get("targets") or []:
            app = app or target.get("name")
            for prop in target.get("modified") or []:
                name = (prop.get("name") or "").lower()
                if "permissions" in name:
                    scopes += " " + (prop.get("new") or "")
                if "isadminconsent" in name:
                    admin = "true" in (prop.get("new") or "").lower()
        risky = sorted({match.group(0) for match in _RISKY_SCOPES.finditer(scopes)}, key=str.lower)
        if not risky:
            continue
        yield Finding(
            "identity.oauth_consent", "User consented to an app that can read mail or files",
            "high" if not admin else "medium", "persistence", event.user, event.timestamp,
            f"{'Admin' if admin else 'User'} consent to '{app or '?'}' with {', '.join(risky)}"
            + (" and offline access, so it keeps working after a password reset." if "offline_access" in scopes else "."),
            [event.event_id], [], {"app": app, "scopes": risky, "admin_consent": admin,
                                   "app_id": _obj(event.details.get("additional")).get("AppId")},
        )


_APP_CREDENTIAL = re.compile(
    r"^(add service principal credentials|update application . certificates and secrets management|"
    r"add service principal|add application|add owner to application|add owner to service principal)$", re.I)
_PRIVILEGE = re.compile(
    r"^(add member to role|add eligible member to role|add member to role in pim completed.*|"
    r"(add|update|delete) conditional access policy|update authentication methods policy|"
    r"set company information|set domain authentication|add unverified domain|verify domain)$", re.I)


def _actor_signal(ctx: Context, event: Event, at_the_time: bool = False) -> tuple[bool, str]:
    before = event.timestamp if at_the_time else None
    novel = bool(event.ip) and not ctx.baseline.familiar_source(event.user, event.ip, before)
    if novel and at_the_time and ctx.baseline.routine(event.user, event.ip):
        novel = False  # new on the day, but the user's home or office for the rest of the evidence
    return novel, (f" from {_ip_label(ctx, event.ip)}, which is unusual for this account." if novel else ".")


def _target_names(event: Event) -> str:
    names = [str(t.get("name") or t.get("upn") or "") for t in event.details.get("targets") or []]
    return ", ".join(n for n in names if n)[:200] or "?"


@detection(
    "identity.app_credential_added", "Credential or owner added to an app", "persistence", (Source.ENTRA_AUDIT,),
    "A secret, certificate or owner added to an app registration or service principal, or a new app created. "
    "App credentials survive password resets and MFA. High from an unfamiliar IP, low from the actor's usual place.",
)
def _app_credential(ctx: Context):
    for event in ctx.by_source(Source.ENTRA_AUDIT):
        if not _APP_CREDENTIAL.match(event.operation.strip()):
            continue
        novel, where = _actor_signal(ctx, event)
        yield Finding(
            "identity.app_credential_added", "Credential or owner added to an app", "high" if novel else "low",
            "persistence", event.user, event.timestamp,
            f"{event.operation} on {_target_names(event)}{where}",
            [event.event_id], [event.ip] if novel and event.ip else [],
            {"app": _target_names(event), "operation": event.operation, "novel_ip": novel},
        )


@detection(
    "identity.privilege_change", "Admin role, Conditional Access or tenant security change", "privilege_escalation",
    (Source.ENTRA_AUDIT,),
    "Role assignments, Conditional Access or authentication-method policy changes, and domain federation changes. "
    "High from an unfamiliar IP, low from the actor's usual place.",
)
def _privilege_change(ctx: Context):
    for event in ctx.by_source(Source.ENTRA_AUDIT):
        if not _PRIVILEGE.match(event.operation.strip()):
            continue
        novel, where = _actor_signal(ctx, event)
        yield Finding(
            "identity.privilege_change", "Admin role, Conditional Access or tenant security change",
            "high" if novel else "low", "privilege_escalation", event.user, event.timestamp,
            f"{event.operation}: {_target_names(event)}{where}",
            [event.event_id], [event.ip] if novel and event.ip else [],
            {"operation": event.operation, "targets": _target_names(event), "novel_ip": novel},
        )


# ------------------------------------------------- beyond the mailbox (v11)

# Device Registration Service: the resource a rogue device signs in to before Entra hands it a Primary Refresh Token.
DRS_APP_ID = "01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9"
# ROADtools-style default: DESKTOP- and eight hex characters. Windows itself uses seven alphanumerics.
_ROGUE_DEVICE_NAME = re.compile(r"^DESKTOP-[0-9A-F]{8}$")
_DEVICE_REGISTERED = re.compile(r"^(register device|add device|add registered owner to device|"
                                r"add registered users to device)$", re.I)


def _device_name(event: Event) -> str | None:
    for target in event.details.get("targets") or []:
        if (target.get("type") or "").lower() == "device" and target.get("name"):
            return str(target["name"])
    names = [str(t.get("name")) for t in event.details.get("targets") or [] if t.get("name")]
    return names[0] if names else None


@detection(
    "identity.device_registered", "Device registered or joined to the account", "persistence", (Source.ENTRA_AUDIT,),
    "A device registered in Entra ID gets a Primary Refresh Token that survives a password reset and satisfies "
    "'registered device' Conditional Access. High from an unfamiliar IP or with the DESKTOP- plus eight hex name "
    "that ROADtools gives rogue devices; low from the user's usual place.",
)
def _device_registered(ctx: Context):
    for event in ctx.by_source(Source.ENTRA_AUDIT):
        if not _DEVICE_REGISTERED.match(event.operation.strip()):
            continue
        name = _device_name(event)
        rogue_name = bool(name and _ROGUE_DEVICE_NAME.match(name))
        novel, where = _actor_signal(ctx, event, at_the_time=True)
        severity = "high" if novel or rogue_name else "low"
        yield Finding(
            "identity.device_registered", "Device registered or joined to the account", severity, "persistence",
            event.user, event.timestamp,
            f"{event.operation}: '{name or '?'}'"
            + (" (DESKTOP- and eight hex characters, the name rogue-device tools generate)" if rogue_name else "")
            + where + (" A registered device keeps signing in after a password reset." if severity == "high" else ""),
            [event.event_id], [event.ip] if novel and event.ip else [],
            {"device": name, "rogue_name": rogue_name, "novel_ip": novel, "operation": event.operation},
        )


@detection(
    "signin.device_registration_service", "Sign-in to the Device Registration Service from unfamiliar infrastructure",
    "persistence", (Source.ENTRA_SIGNIN,),
    "A token used against the Device Registration Service from a hosting network or an address the user never uses: "
    "the step where a stolen session is turned into a registered device.",
)
def _drs_signin(ctx: Context):
    def is_drs(event: Event) -> bool:
        return (event.details.get("resource_id") or "").lower() == DRS_APP_ID or \
            (event.details.get("resource") or "").lower() == "device registration service"

    for (user, ip), events in _group([e for e in _successful_signins(ctx) if is_drs(e)], lambda e: (e.user, e.ip)).items():
        if ctx.baseline.familiar_source(user, ip):
            continue
        info = ctx.baseline.enricher.info(ip)
        yield Finding(
            "signin.device_registration_service",
            "Sign-in to the Device Registration Service from unfamiliar infrastructure",
            "high" if info and info.hosting else "medium", "persistence", user, events[0].timestamp,
            f"{len(events)} sign-in(s) to the Device Registration Service from {_ip_label(ctx, ip)}, which this user "
            "never uses. That is how a stolen token becomes a device the attacker controls.",
            [e.event_id for e in events], [ip] if ip else [], {"hosting": bool(info and info.hosting)},
        )


_SECURITY_INFO_DELETED = re.compile(r"(user|admin) deleted security info|delete user authentication method|"
                                    r"user deleted all security info", re.I)
_SECURITY_INFO_ADDED = re.compile(r"(user|admin) registered (all required )?security info", re.I)


@detection(
    "identity.mfa_swap", "MFA methods removed and replaced within minutes", "persistence", (Source.ENTRA_AUDIT,),
    "The account's security info is deleted and new info registered within 30 minutes: the attacker swapping the "
    "victim's MFA for their own, so the victim can't approve or reset anything. High from an unfamiliar IP, low "
    "from the user's usual place (a new phone).",
)
def _mfa_swap(ctx: Context):
    events = ctx.by_source(Source.ENTRA_AUDIT)
    for user, mine in _group([e for e in events if _SECURITY_INFO_DELETED.search(e.operation)
                              or _SECURITY_INFO_ADDED.search(e.operation)], lambda e: e.user).items():
        deleted = [e for e in mine if _SECURITY_INFO_DELETED.search(e.operation)]
        for removal in deleted:
            added = [e for e in mine if _SECURITY_INFO_ADDED.search(e.operation)
                     and timedelta(0) <= e.timestamp - removal.timestamp <= timedelta(minutes=30)]
            if not added:
                continue
            novel, where = _actor_signal(ctx, added[0], at_the_time=True)
            yield Finding(
                "identity.mfa_swap", "MFA methods removed and replaced within minutes", "high" if novel else "low",
                "persistence", user, removal.timestamp,
                f"{removal.operation} at {removal.timestamp:%H:%M}Z, then {added[0].operation} "
                f"{int((added[0].timestamp - removal.timestamp).total_seconds() // 60)} minute(s) later{where}",
                [removal.event_id] + [e.event_id for e in added], [added[0].ip] if novel and added[0].ip else [],
                {"novel_ip": novel},
            )
            break


def _params(event: Event) -> dict[str, Any]:
    params = event.details.get("parameters")
    return params if isinstance(params, dict) else {}


def _param(params: dict[str, Any], name: str) -> str:
    for key, value in params.items():
        if key.lower() == name.lower():
            return "" if value is None else str(value)
    return ""


_FALSE = {"false", "$false", "0", "no"}
_TRUE = {"true", "$true", "1", "yes"}


@detection(
    "mailflow.inbound_connector", "Inbound mail connector created or changed", "persistence",
    (Source.UNIFIED_AUDIT_LOG,),
    "An inbound connector tells Exchange to trust mail from a partner's servers and can skip spam filtering. "
    "Attackers add one for a domain they control, then use it again after the tenant thinks it's clean. High from "
    "an unfamiliar IP, low from the admin's usual place.",
)
def _inbound_connector(ctx: Context):
    for event in ctx.by_source(Source.UNIFIED_AUDIT_LOG):
        if event.operation.lower() not in {"new-inboundconnector", "set-inboundconnector"}:
            continue
        params = _params(event)
        novel, where = _actor_signal(ctx, event, at_the_time=True)
        domains = _param(params, "SenderDomains") or _param(params, "TlsSenderCertificateName") or "?"
        yield Finding(
            "mailflow.inbound_connector", "Inbound mail connector created or changed", "high" if novel else "low",
            "persistence", event.user, event.timestamp,
            f"{event.operation} '{_param(params, 'Name') or event.details.get('object_id') or '?'}' trusting mail from "
            f"{domains}{where}",
            [event.event_id], [event.ip] if novel and event.ip else [],
            {"connector": _param(params, "Name"), "sender_domains": domains, "novel_ip": novel},
        )


_RULE_ACTIONS = ("RedirectMessageTo", "BlindCopyTo", "AddToRecipients", "CopyTo", "AddManagerAsRecipientType")


@detection(
    "mailflow.transport_rule", "Mail flow rule that copies, redirects or unfilters mail", "persistence",
    (Source.UNIFIED_AUDIT_LOG,),
    "A tenant-wide transport rule that sends copies of mail outside, redirects it, deletes it or sets SCL -1 so it "
    "skips spam filtering. One rule reads every mailbox, and it isn't on any user's inbox.",
)
def _transport_rule(ctx: Context):
    for event in ctx.by_source(Source.UNIFIED_AUDIT_LOG):
        if event.operation.lower() not in {"new-transportrule", "set-transportrule"}:
            continue
        params = _params(event)
        recipients = [v for name in _RULE_ACTIONS for v in re.split(r"[;, ]+", _param(params, name)) if "@" in v]
        external = [r for r in recipients if ctx.is_external(r)]
        unfiltered = _param(params, "SetSCL").strip() == "-1"
        deletes = _param(params, "DeleteMessage").lower() in _TRUE
        if not (recipients or unfiltered or deletes):
            continue
        novel, where = _actor_signal(ctx, event, at_the_time=True)
        what = []
        if external:
            what.append("copies or redirects mail to " + ", ".join(external[:3]))
        elif recipients:
            what.append("copies or redirects mail to " + ", ".join(recipients[:3]))
        if unfiltered:
            what.append("sets SCL -1 so matching mail skips spam filtering")
        if deletes:
            what.append("deletes matching mail")
        yield Finding(
            "mailflow.transport_rule", "Mail flow rule that copies, redirects or unfilters mail",
            "high" if external or novel else "medium", "persistence", event.user, event.timestamp,
            f"{event.operation} '{_param(params, 'Name') or '?'}': {'; '.join(what)}{where}",
            [event.event_id], [event.ip] if novel and event.ip else [],
            {"rule": _param(params, "Name"), "recipients": recipients, "external": external, "scl_bypass": unfiltered,
             "novel_ip": novel},
        )


@detection(
    "mailflow.auto_forward_enabled", "Automatic forwarding to outside domains allowed", "defense_evasion",
    (Source.UNIFIED_AUDIT_LOG,),
    "A remote domain or the outbound spam policy changed to allow automatic forwarding outside the tenant, "
    "which Microsoft blocks by default. It is what lets an inbox rule's forwarding actually leave.",
)
def _auto_forward_enabled(ctx: Context):
    for event in ctx.by_source(Source.UNIFIED_AUDIT_LOG):
        op = event.operation.lower()
        params = _params(event)
        allowed = (op in {"set-remotedomain", "new-remotedomain"} and _param(params, "AutoForwardEnabled").lower() in _TRUE) \
            or (op in {"set-hostedoutboundspamfilterpolicy", "new-hostedoutboundspamfilterpolicy"}
                and _param(params, "AutoForwardingMode").lower() == "on")
        if not allowed:
            continue
        novel, where = _actor_signal(ctx, event, at_the_time=True)
        yield Finding(
            "mailflow.auto_forward_enabled", "Automatic forwarding to outside domains allowed",
            "high" if novel else "medium", "defense_evasion", event.user, event.timestamp,
            f"{event.operation} on '{_param(params, 'Identity') or _param(params, 'Name') or '?'}' allows automatic "
            f"forwarding outside the tenant{where}",
            [event.event_id], [event.ip] if novel and event.ip else [], {"operation": event.operation, "novel_ip": novel},
        )


@detection(
    "mailflow.power_automate_flow", "Power Automate flow created with a mail connector", "persistence",
    (Source.UNIFIED_AUDIT_LOG,),
    "A flow that uses the Outlook connector can forward or copy mail on a trigger and keeps running after a "
    "password reset. High from an unfamiliar IP, low from the user's usual place.",
)
def _power_automate(ctx: Context):
    for event in ctx.by_source(Source.UNIFIED_AUDIT_LOG):
        if event.operation.lower() not in {"createflow", "editflow"}:
            continue
        connectors = str(event.details.get("flowConnectorNames") or "")
        if "outlook" not in connectors.lower() and "exchange" not in connectors.lower():
            continue
        novel, where = _actor_signal(ctx, event, at_the_time=True)
        yield Finding(
            "mailflow.power_automate_flow", "Power Automate flow created with a mail connector",
            "high" if novel else "low", "persistence", event.user, event.timestamp,
            f"{event.operation} using {connectors[:200]}{where} Flows keep running after a password reset.",
            [event.event_id], [event.ip] if novel and event.ip else [], {"connectors": connectors[:200], "novel_ip": novel},
        )


_ADMIN_ROLE = re.compile(r"admin|administrator", re.I)


@detection(
    "identity.backdoor_admin", "New account created and given an admin role", "privilege_escalation",
    (Source.ENTRA_AUDIT,),
    "An account is created and, within a day, given an administrator role by the same actor: a backdoor admin "
    "that survives the original victim's reset. High when the actor was on an unfamiliar network for either step.",
)
def _backdoor_admin(ctx: Context):
    audit = ctx.by_source(Source.ENTRA_AUDIT)
    created = [e for e in audit if e.operation.lower() == "add user"]
    roles = [e for e in audit if e.operation.lower() in {"add member to role", "add eligible member to role"}]
    for new in created:
        account = next((t.get("upn") or t.get("name") for t in new.details.get("targets") or [] if t.get("upn") or t.get("name")), None)
        if not account:
            continue
        for grant in roles:
            if grant.user != new.user or not timedelta(0) <= grant.timestamp - new.timestamp <= timedelta(hours=24):
                continue
            targets = grant.details.get("targets") or []
            if not any(account.lower() in str(t.get("upn") or t.get("name") or "").lower() for t in targets):
                continue
            role = next((m.get("new") for t in targets for m in t.get("modified") or []
                         if "role.displayname" in (m.get("name") or "").lower()), None) or _target_names(grant)
            if not _ADMIN_ROLE.search(str(role)):
                continue
            novel = any(_actor_signal(ctx, e, at_the_time=True)[0] for e in (new, grant))
            yield Finding(
                "identity.backdoor_admin", "New account created and given an admin role", "high" if novel else "medium",
                "privilege_escalation", new.user, new.timestamp,
                f"{new.user or '?'} created {account} and gave it {str(role).strip(chr(34))[:80]} "
                f"{int((grant.timestamp - new.timestamp).total_seconds() // 60)} minute(s) later"
                + (", from a network unusual for this account." if novel else "."),
                [new.event_id, grant.event_id], sorted({e.ip for e in (new, grant) if e.ip}) if novel else [],
                {"account": account, "role": str(role).strip('"')[:80], "novel_ip": novel},
            )
            break


@detection(
    "evasion.audit_tampering", "Auditing turned off or bypassed", "defense_evasion", (Source.UNIFIED_AUDIT_LOG,),
    "Unified audit ingestion switched off, mailbox auditing disabled or bypassed for an account, or audit retention "
    "shortened. Always high: after it, silence in the logs is not innocence.",
)
def _audit_tampering(ctx: Context):
    for event in ctx.by_source(Source.UNIFIED_AUDIT_LOG):
        op = event.operation.lower()
        params = _params(event)
        what = None
        if op == "set-adminauditlogconfig" and _param(params, "UnifiedAuditLogIngestionEnabled").lower() in _FALSE:
            what = "turned off unified audit log ingestion for the whole tenant"
        elif op == "set-mailboxauditbypassassociation" and _param(params, "AuditBypassEnabled").lower() in _TRUE:
            what = f"exempted {_param(params, 'Identity') or 'an account'} from mailbox auditing"
        elif op == "set-mailbox" and _param(params, "AuditEnabled").lower() in _FALSE:
            what = f"turned off mailbox auditing on {_param(params, 'Identity') or 'a mailbox'}"
        elif op == "set-organizationconfig" and _param(params, "AuditDisabled").lower() in _TRUE:
            what = "turned off mailbox auditing for the whole organization"
        elif op in {"new-unifiedauditlogretentionpolicy", "set-unifiedauditlogretentionpolicy"} and \
                _param(params, "RetentionDuration").lower() in {"sevendays", "onemonth"}:
            what = f"set audit retention to {_param(params, 'RetentionDuration')}"
        if not what:
            continue
        novel, where = _actor_signal(ctx, event, at_the_time=True)
        yield Finding(
            "evasion.audit_tampering", "Auditing turned off or bypassed", "high", "defense_evasion", event.user,
            event.timestamp, f"{event.operation} {what}{where} Activity after this may be missing from the logs.",
            [event.event_id], [event.ip] if novel and event.ip else [], {"operation": event.operation, "what": what},
        )


_WEAKEN = re.compile(r"^(disable strong authentication|delete conditional access policy|delete policy|"
                     r"set federation settings on domain)$", re.I)


@detection(
    "evasion.security_weakened", "MFA or Conditional Access weakened", "defense_evasion", (Source.ENTRA_AUDIT,),
    "Per-user MFA disabled, a Conditional Access policy deleted or domain federation changed. High from an "
    "unfamiliar IP, medium from the actor's usual place.",
)
def _security_weakened(ctx: Context):
    for event in ctx.by_source(Source.ENTRA_AUDIT):
        op = event.operation.strip()
        if not _WEAKEN.match(op):
            continue
        if op.lower() == "delete policy" and (event.details.get("category") or "").lower() != "policy":
            continue
        novel, where = _actor_signal(ctx, event, at_the_time=True)
        yield Finding(
            "evasion.security_weakened", "MFA or Conditional Access weakened", "high" if novel else "medium",
            "defense_evasion", event.user, event.timestamp, f"{op}: {_target_names(event)}{where}",
            [event.event_id], [event.ip] if novel and event.ip else [], {"operation": op, "novel_ip": novel},
        )


def _shown_names(event: Event) -> list[tuple[str, str]]:
    """The attacker-chosen names an event carries, as (what, value) pairs."""
    names: list[tuple[str, str]] = []
    if event.source is Source.UNIFIED_AUDIT_LOG:
        for key in ("Name", "Identity", "DisplayName"):
            value = _param(_params(event), key)
            if value:
                names.append((key.lower(), value))
    elif event.source is Source.ENTRA_AUDIT:
        names += [("target", str(t.get("name") or t.get("upn"))) for t in event.details.get("targets") or []
                  if t.get("name") or t.get("upn")]
    if event.user_agent:
        names.append(("user agent", event.user_agent))
    return names


@detection(
    "evasion.hidden_text", "Name built to look like something else", "defense_evasion",
    (Source.UNIFIED_AUDIT_LOG, Source.ENTRA_AUDIT, Source.ENTRA_SIGNIN),
    "A rule, app, device or account name, or a user agent, holding direction overrides, invisible characters, "
    "terminal escape sequences or letters from two alphabets in one word. People don't type these; they are put "
    "there to make a name read as something else or to tamper with the tools reading the logs.",
)
def _hidden_text(ctx: Context):
    seen: set[tuple[str | None, str]] = set()
    for event in ctx.events:
        if event.source not in (Source.UNIFIED_AUDIT_LOG, Source.ENTRA_AUDIT, Source.ENTRA_SIGNIN):
            continue
        for what, value in _shown_names(event):
            hidden = hidden_characters(value)
            scripts = mixed_script(value) if what != "user agent" else []
            if not hidden and not scripts or (event.user, value) in seen:
                continue
            seen.add((event.user, value))
            escape = any(int(code[2:], 16) < 0x20 or 0x7f <= int(code[2:], 16) <= 0x9f for code in hidden)
            reasons = []
            if hidden:
                reasons.append("hidden or control characters " + ", ".join(hidden[:6]))
            if scripts:
                reasons.append("letters from " + " and ".join(s.title() for s in scripts) + " mixed in one word")
            yield Finding(
                "evasion.hidden_text", "Name built to look like something else", "high" if escape else "medium",
                "defense_evasion", event.user, event.timestamp,
                f"{event.operation}: the {what} '{one_line(value, 120)}' has {'; '.join(reasons)}.",
                [event.event_id], [], {"field": what, "shown": one_line(value, 200), "hidden": hidden,
                                       "scripts": scripts, "escape_sequence": escape},
            )


def _texts(details: dict[str, Any]) -> list[tuple[str, str]]:
    """Strings inside an event's details that could carry prose or markup, with where they sit.

    Bounded so a hostile record stays cheap, and skipping values with no space or markup character (IDs,
    addresses, times), which can't hold an instruction to a model. Depth first, last child first, at most 200
    strings, six levels deep and 50 items per list. Scalars are tested in place instead of being queued, which
    keeps a month of logs fast: almost every value is skipped.
    """
    out: list[tuple[str, str]] = []
    path: list[Any] = []

    def keep(value: str) -> None:
        if len(value) >= 12 and (" " in value or "<" in value or "[" in value or "{" in value or "#" in value):
            out.append((".".join(map(str, path)) or "value", value))

    def visit(value: Any, depth: int) -> None:
        # ``value`` is a container at ``depth``; its children sit at depth + 1.
        deeper = depth + 1 < 6
        if isinstance(value, dict):
            for key, child in reversed(value.items()):
                if len(out) >= 200:
                    return
                cls = child.__class__
                if cls is str:
                    if len(child) >= 12:
                        path.append(key)
                        keep(child)
                        path.pop()
                elif deeper and (cls is dict or cls is list or isinstance(child, (dict, list, tuple))):
                    path.append(key)
                    visit(child, depth + 1)
                    path.pop()
        else:
            for child in reversed(value[:50]):
                if len(out) >= 200:
                    return
                cls = child.__class__
                if cls is str:
                    keep(child)
                elif deeper and (cls is dict or cls is list or isinstance(child, (dict, list, tuple))):
                    visit(child, depth + 1)

    if details.__class__ is str:
        keep(details)
    elif isinstance(details, dict) and "mail_items" in details:
        # A busy mailbox's read events list thousands of message IDs, none of them prose. They are screened in
        # one pass below and only walked one by one when the batch holds a trigger word.
        items = details["mail_items"]
        visit({key: value for key, value in details.items() if key != "mail_items"}, 0)
        if isinstance(items, list) and len(out) < 200:
            batch = [item.get("id") for item in items[:50] if isinstance(item, dict) and isinstance(item.get("id"), str)]
            joined = "\n".join(batch).lower()
            if any(word in joined for word in _AI_TRIGGER):
                path.append("mail_items")
                visit(items, 1)
                path.pop()
    elif isinstance(details, (dict, list, tuple)):
        visit(details, 0)
    return out


@detection(
    "evasion.ai_injection", "Text aimed at an AI tool", "defense_evasion", (),
    "Log text that addresses a language model instead of a person: 'ignore previous instructions', chat role "
    "tags, tool-call syntax, or a request to call the activity benign. Whoever wrote it expected an AI assistant "
    "to read these logs. Case Zero shows it as evidence and defangs it before any model sees it.",
)
def _ai_injection(ctx: Context):
    seen: set[tuple[str | None, str]] = set()
    checked: dict[str, list[str]] = {}
    for event in ctx.events:
        candidates = _texts(event.details)
        if event.user_agent:
            candidates.append(("user agent", event.user_agent))
        for where, value in candidates:
            reasons = checked.get(value)
            if reasons is None:
                reasons = checked[value] = ai_directed(value)
            if not reasons or (event.user, value) in seen:
                continue
            seen.add((event.user, value))
            yield Finding(
                "evasion.ai_injection", "Text aimed at an AI tool", "medium", "defense_evasion", event.user,
                event.timestamp,
                f"{event.operation}: the {where.replace('_', ' ')} {'; '.join(reasons)}: '{spotlight(value, 160)}'.",
                [event.event_id], [event.ip] if event.ip else [],
                {"field": where, "shown": spotlight(value, 400), "reasons": reasons},
            )


# ---------------------------------------------------------- google workspace

# Checks shared across platforms: other modules treat these alike.
OAUTH_GRANTS = ("identity.oauth_consent", "google.oauth_mail_grant")
FORWARDING = ("mailbox.external_forwarding", "mailbox.forwarding_in_place", "google.forwarding_out_of_domain")

_GOOGLE_WARNING_HIGH = {"user_signed_out_due_to_suspicious_session_cookie", "account_disabled_hijacked",
                        "suspicious_login", "suspicious_programmatic_login", "suspicious_login_less_secure_app",
                        "gov_attack_warning"}
_GOOGLE_WARNING_TEXT = {
    "user_signed_out_due_to_suspicious_session_cookie": "Google signed the user out because a session cookie was "
                                                         "used suspiciously, the mark of a stolen (AiTM) cookie",
    "account_disabled_hijacked": "Google disabled the account as hijacked",
    "suspicious_login": "Google flagged a suspicious login",
    "suspicious_programmatic_login": "Google flagged a suspicious programmatic login",
    "suspicious_login_less_secure_app": "Google flagged a suspicious login from a less secure app",
    "gov_attack_warning": "Google warned of a government-backed attack",
}
_GMAIL_SCOPE = re.compile(r"https://(mail\.google\.com/|www\.googleapis\.com/auth/gmail\.[a-z.]+)", re.I)
_FULL_MAIL = ("mail.google.com", "gmail.readonly", "gmail.modify")


def _google_grants(ctx: Context) -> list[tuple[Event, list[str], set[str]]]:
    """Each Gmail-scoped grant, its Gmail scopes, and the other users in the evidence who use the same app."""
    grants = [e for e in ctx.by_source(Source.GOOGLE_AUDIT) if e.operation == "token.authorize"]
    users_by_app: dict[str, set[str]] = defaultdict(set)
    for event in grants:
        users_by_app[_client(event)].add(event.user or "")
    out = []
    for event in grants:
        scopes = [s for s in event.details.get("scopes") or [] if _GMAIL_SCOPE.match(s)]
        if scopes:
            out.append((event, scopes, users_by_app[_client(event)] - {event.user or ""}))
    return out


def _client(event: Event) -> str:
    return str(event.details.get("app_id") or event.application or "?").lower()


_GOOGLE_SECURITY = {
    "2sv_disable": "turned off 2-step verification",
    "recovery_email_edit": "changed the recovery email",
    "recovery_phone_edit": "changed the recovery phone",
    "recovery_secret_qa_edit": "changed the recovery question",
    "titanium_unenroll": "left Advanced Protection",
    "password_edit": "changed the password",
}


@detection(
    "google.account_warning", "Google flagged the account", "initial_access", (Source.GOOGLE_LOGIN,),
    "Google's own risk signals in the login audit: a suspicious login, a session cookie used suspiciously (the "
    "trace of an adversary-in-the-middle kit replaying a stolen cookie), or an account disabled as hijacked. Also "
    "a successful login Google marked suspicious.",
)
def _google_warning(ctx: Context):
    flagged = [e for e in ctx.by_source(Source.GOOGLE_LOGIN)
               if e.operation == "GoogleAccountWarning"
               or (e.operation == "SignIn" and e.success and e.details.get("is_suspicious") is True)]
    for (user, name), events in _group(flagged, lambda e: (e.user, e.details.get("event_name"))).items():
        first = events[0]
        if first.operation == "SignIn":
            text, severity = f"Google marked a successful login from {_ip_label(ctx, first.ip)} as suspicious", "high"
            ips = sorted({e.ip for e in events if e.ip})
        else:
            text = _GOOGLE_WARNING_TEXT.get(name, f"Google raised '{name}'")
            severity, ips = ("high" if name in _GOOGLE_WARNING_HIGH else "medium"), []
        yield Finding("google.account_warning", "Google flagged the account", severity, "initial_access", user,
                      first.timestamp, f"{text}" + (f" ({len(events)} times)." if len(events) > 1 else "."),
                      [e.event_id for e in events][:20], ips, {"google_event": name})


@detection(
    "google.forwarding_out_of_domain", "Gmail forwarding to an outside address", "persistence", (Source.GOOGLE_AUDIT,),
    "The user turned on automatic forwarding to an address outside the domain. High when it was set from a place "
    "the account doesn't normally use, medium otherwise: people do forward to personal accounts.",
)
def _google_forwarding(ctx: Context):
    for event in ctx.by_source(Source.GOOGLE_AUDIT):
        if event.details.get("event_name") != "email_forwarding_out_of_domain":
            continue
        target = event.details.get("forward_to")
        novel, where = _actor_signal(ctx, event, at_the_time=True)
        yield Finding(
            "google.forwarding_out_of_domain", "Gmail forwarding to an outside address", "high" if novel else "medium",
            "persistence", event.user, event.timestamp,
            f"Automatic forwarding to {target or 'an outside address'} was turned on{where}",
            [event.event_id], [event.ip] if event.ip and novel else [],
            {"forward_to": target, "forward_targets": [target] if target else []},
        )


@detection(
    "google.oauth_mail_grant", "User gave an app access to Gmail", "persistence", (Source.GOOGLE_AUDIT,),
    "A user authorized a third-party app with Gmail scopes. The app keeps its token after a password change. Low "
    "for an app three or more colleagues also use. Otherwise high when it was granted from an unfamiliar place or "
    "can read the whole mailbox, and medium for narrower Gmail access.",
)
def _google_oauth(ctx: Context):
    for event, scopes, others in _google_grants(ctx):
        novel, where = _actor_signal(ctx, event, at_the_time=True)
        full = any(s.lower().rstrip("/").endswith(_FULL_MAIL) for s in scopes)
        severity = "low" if len(others) >= 3 else "high" if novel or full else "medium"
        yield Finding(
            "google.oauth_mail_grant", "User gave an app access to Gmail", severity, "persistence", event.user,
            event.timestamp, f"'{event.application}' was given {', '.join(scopes)}{where}",
            [event.event_id], [event.ip] if event.ip and novel else [],
            {"app": event.application, "app_id": event.details.get("app_id"), "client_id": event.details.get("app_id"),
             "scopes": scopes, "colleagues_using_app": len(others)},
        )


@detection(
    "google.app_mail_access", "Unvetted app read Gmail from unfamiliar infrastructure", "collection",
    (Source.GOOGLE_AUDIT,),
    "API calls to Gmail by an app that only this user authorized, made from a hosting or VPN network or an address "
    "never used by the account. That is the attacker reading mail with the app's token.",
)
def _google_app_access(ctx: Context):
    suspect = {(_client(e), e.user) for e, _, others in _google_grants(ctx) if len(others) < 3}
    calls = [e for e in ctx.by_source(Source.GOOGLE_AUDIT)
             if e.operation == "token.activity" and (_client(e), e.user) in suspect
             and str(_obj(e.details.get("parameters")).get("api_name", "")).lower() == "gmail"]
    for (user, client, ip), events in _group(calls, lambda e: (e.user, _client(e), e.ip)).items():
        if ctx.baseline.familiar_source(user, ip, events[0].timestamp) or ctx.baseline.routine(user, ip):
            continue
        first = events[0]
        yield Finding(
            "google.app_mail_access", "Unvetted app read Gmail from unfamiliar infrastructure", "high", "collection",
            user, first.timestamp,
            f"'{first.application}' made {len(events)} Gmail API call(s) from {_ip_label(ctx, ip)}.",
            [e.event_id for e in events][:50], [ip] if ip else [], {"app": first.application, "app_id": client},
        )


@detection(
    "google.account_security_changed", "Recovery details or 2-step verification changed", "persistence",
    (Source.GOOGLE_AUDIT,),
    "Recovery email or phone changed, 2-step verification turned off, or Advanced Protection left. From hosting or "
    "VPN infrastructure the account doesn't use, this hands it to whoever made the change: high (medium for a "
    "password change). From another new place, such as a hotel, medium. From the user's usual place, low.",
)
def _google_security(ctx: Context):
    for event in ctx.by_source(Source.GOOGLE_AUDIT):
        name = event.details.get("event_name")
        if event.details.get("google_app") != "user_accounts" or name not in _GOOGLE_SECURITY:
            continue
        novel, where = _actor_signal(ctx, event, at_the_time=True)
        info = ctx.baseline.enricher.info(event.ip)
        if not novel:
            severity = "low"
        elif info and info.hosting:
            severity = "medium" if name == "password_edit" else "high"
        else:
            severity = "medium"
        yield Finding(
            "google.account_security_changed", "Recovery details or 2-step verification changed", severity,
            "persistence", event.user, event.timestamp, f"The account {_GOOGLE_SECURITY[name]}{where}",
            [event.event_id], [event.ip] if event.ip and novel else [], {"change": name},
        )


# ---------------------------------------------------------------------- okta

_OKTA_PUSH_FAIL = {"MfaPushDenied"}


@detection(
    "okta.push_fatigue", "Okta push fatigue followed by success", "initial_access", (Source.OKTA,),
    "Five or more Okta Verify pushes denied or failed within ten minutes, then a successful MFA or sign-in for the "
    "same user within the next hour. The user gave in to the prompts.",
)
def _okta_push(ctx: Context):
    events = [e for e in ctx.by_source(Source.OKTA) if e.user]
    for user, items in _group(events, lambda e: e.user).items():
        failures: list[Event] = []
        for event in items:
            failed_push = event.operation in _OKTA_PUSH_FAIL or (
                event.operation == "MfaVerify" and event.success is False
                and "push" in str(event.details.get("factor") or "").lower())
            if failed_push:
                failures = [f for f in failures if event.timestamp - f.timestamp <= timedelta(minutes=10)] + [event]
            elif (event.operation in ("MfaVerify", "SignIn", "SSO") and event.success and len(failures) >= 5
                  and event.timestamp - failures[-1].timestamp <= timedelta(hours=1)):
                ips = sorted({e.ip for e in failures + [event] if e.ip})
                # The pushes the attacker triggered, and the session the approval opened, belong to the same story.
                window = [e for e in items if failures[0].timestamp - timedelta(minutes=1) <= e.timestamp
                          <= event.timestamp + timedelta(minutes=2) and e.ip in ips
                          and e.operation in ("MfaPushSent", "MfaVerify", "SignIn", "SSO") and e is not event]
                yield Finding(
                    "okta.push_fatigue", "Okta push fatigue followed by success", "high", "initial_access", user,
                    event.timestamp,
                    f"{len(failures)} Okta Verify pushes were denied or failed in "
                    f"{_minutes(failures[0].timestamp, failures[-1].timestamp)} minutes, then the user approved one "
                    f"for a session from {_ip_label(ctx, event.ip)}.",
                    list(dict.fromkeys([f.event_id for f in failures] + [event.event_id] + [e.event_id for e in window])),
                    ips, {"failed_prompts": len(failures), "approved_with": event.details.get("factor")},
                )
                failures = []


@detection(
    "okta.risk_flagged", "Okta flagged the sign-in", "initial_access", (Source.OKTA,),
    "A successful Okta sign-in that Okta itself marked: high risk or a suspected threat, or from an anonymizing "
    "proxy. High for risk and threats, medium for a proxy on its own.",
)
def _okta_risk(ctx: Context):
    flagged = [e for e in ctx.by_source(Source.OKTA)
               if e.success and e.operation in ("SignIn", "MfaVerify", "SSO")
               and (e.details.get("risk_level") == "HIGH" or e.details.get("threat_suspected") or e.details.get("is_proxy"))]
    for (user, ip), events in _group(flagged, lambda e: (e.user, e.ip)).items():
        if ctx.baseline.familiar_source(user, ip, events[0].timestamp):
            continue
        risky = [e for e in events if e.details.get("risk_level") == "HIGH" or e.details.get("threat_suspected")]
        first = (risky or events)[0]
        what = ("Okta rated it high risk" if first.details.get("risk_level") == "HIGH" else
                "Okta suspected a threat" if first.details.get("threat_suspected") else "it came through an anonymizing proxy")
        yield Finding(
            "okta.risk_flagged", "Okta flagged the sign-in", "high" if risky else "medium", "initial_access", user,
            first.timestamp, f"Successful Okta sign-in from {_ip_label(ctx, ip)}: {what}.",
            [e.event_id for e in events][:20], [ip] if ip else [],
            {"risk": first.details.get("risk"), "proxy": bool(first.details.get("is_proxy"))},
        )


@detection(
    "okta.factor_added", "New Okta MFA factor or password change from an unfamiliar place", "persistence",
    (Source.OKTA,),
    "A factor enrolled, or the password changed or reset, from an address the user hadn't used before that day. "
    "A second factor in the attacker's hands survives the password reset. High for a factor, medium for a "
    "password. From the user's usual place it is low.",
)
def _okta_factor(ctx: Context):
    for event in ctx.by_source(Source.OKTA):
        if event.operation not in ("MfaFactorAdded", "PasswordChange", "PasswordReset") or event.success is False:
            continue
        novel, where = _actor_signal(ctx, event, at_the_time=True)
        severity = ("high" if event.operation == "MfaFactorAdded" else "medium") if novel else "low"
        what = {"MfaFactorAdded": f"enrolled a new factor ({event.details.get('factor') or 'unknown type'})",
                "PasswordChange": "changed the password", "PasswordReset": "reset the password"}[event.operation]
        yield Finding(
            "okta.factor_added", "New Okta MFA factor or password change from an unfamiliar place", severity,
            "persistence", event.user, event.timestamp, f"The account {what}{where}",
            [event.event_id], [event.ip] if event.ip and novel else [], {"change": event.operation},
        )


# ----------------------------------------------------------------- collection


@detection(
    "mail.bulk_access_unfamiliar", "Bulk mailbox access from an unfamiliar source", "collection",
    (Source.UNIFIED_AUDIT_LOG,),
    "Ten or more MailItemsAccessed operations within 15 minutes from an IP or app this user has not used. "
    "Needs MailItemsAccessed auditing (Audit Premium or E5).",
)
def _mail_access(ctx: Context):
    accesses = [e for e in ctx.by_source(Source.UNIFIED_AUDIT_LOG) if e.operation == "MailItemsAccessed"]
    for (user, ip), events in _group(accesses, lambda e: (e.user, e.ip)).items():
        if ctx.baseline.familiar_source(user, ip):
            continue
        for window in _bursts(events, timedelta(minutes=15), 10):
            apps = sorted({str(e.details.get("app_id") or e.application) for e in window})
            yield Finding(
                "mail.bulk_access_unfamiliar", "Bulk mailbox access from an unfamiliar source", "high", "collection",
                user, window[0].timestamp,
                f"{len(window)} mailbox read operations in {_minutes(window[0].timestamp, window[-1].timestamp)} minutes "
                f"from {_ip_label(ctx, ip)}" + (f" via {window[0].details.get('client_info')}" if window[0].details.get("client_info") else "") + ".",
                [e.event_id for e in window], [ip] if ip else [], {"operations": len(window), "apps": apps},
            )


@detection(
    "files.bulk_download_unfamiliar", "Bulk file download from an unfamiliar source", "collection",
    (Source.UNIFIED_AUDIT_LOG,),
    "Twenty or more SharePoint or OneDrive downloads within 15 minutes from an IP this user has not used.",
)
def _file_download(ctx: Context):
    downloads = [e for e in ctx.by_source(Source.UNIFIED_AUDIT_LOG) if e.operation in ("FileDownloaded", "FileSyncDownloadedFull")]
    for (user, ip), events in _group(downloads, lambda e: (e.user, e.ip)).items():
        if ctx.baseline.familiar_source(user, ip):
            continue
        for window in _bursts(events, timedelta(minutes=15), 20):
            yield Finding(
                "files.bulk_download_unfamiliar", "Bulk file download from an unfamiliar source", "high", "collection",
                user, window[0].timestamp,
                f"{len(window)} files downloaded in {_minutes(window[0].timestamp, window[-1].timestamp)} minutes from {_ip_label(ctx, ip)}.",
                [e.event_id for e in window], [ip] if ip else [], {"files": len(window)},
            )


@detection(
    "files.anonymous_sharing", "Anonymous or external sharing links created", "exfiltration", (Source.UNIFIED_AUDIT_LOG,),
    "Five or more anyone-with-the-link or external sharing links within an hour, or any from an IP this user "
    "has not used. Attackers share files out instead of downloading them.",
)
def _anonymous_sharing(ctx: Context):
    operations = {"anonymouslinkcreated", "anonymouslinkupdated", "sharinginvitationcreated", "securelinkcreated", "addedtosecurelink"}
    shares = [e for e in ctx.by_source(Source.UNIFIED_AUDIT_LOG) if e.operation.lower() in operations]
    for user, events in _group(shares, lambda e: e.user).items():
        reported: set[str] = set()
        for ip, from_ip in _group(events, lambda e: e.ip).items():
            if ip and not ctx.baseline.familiar_source(user, ip):
                reported.update(e.event_id for e in from_ip)
                yield Finding(
                    "files.anonymous_sharing", "Anonymous or external sharing links created", "high", "exfiltration", user,
                    from_ip[0].timestamp,
                    f"{len(from_ip)} sharing link(s) created from {_ip_label(ctx, ip)}, which is unusual for this user.",
                    [e.event_id for e in from_ip], [ip], {"links": len(from_ip)},
                )
        rest = [e for e in events if e.event_id not in reported]
        for window in _bursts(rest, timedelta(minutes=60), 5):
            yield Finding(
                "files.anonymous_sharing", "Anonymous or external sharing links created", "medium", "exfiltration", user,
                window[0].timestamp,
                f"{len(window)} sharing links created in {_minutes(window[0].timestamp, window[-1].timestamp)} minutes.",
                [e.event_id for e in window], [], {"links": len(window)},
            )


# --------------------------------------------------------------------- impact


@detection(
    "mail.send_from_unfamiliar", "Email sent from an unfamiliar source", "impact", (Source.UNIFIED_AUDIT_LOG,),
    "Messages sent from an IP this user has not used. Flags payment-related subjects, the hallmark of invoice "
    "and payroll fraud.",
)
def _send(ctx: Context):
    sends = [e for e in ctx.by_source(Source.UNIFIED_AUDIT_LOG) if e.operation in ("Send", "SendAs", "SendOnBehalf")]
    for (user, ip), events in _group(sends, lambda e: (e.user, e.ip)).items():
        if not ip or ctx.baseline.familiar_source(user, ip):
            continue
        subjects = [str(_obj(e.details.get("item")).get("Subject") or "") for e in events]
        fraud = sorted({s for s in subjects if _FRAUD_WORDS.search(s)})
        yield Finding(
            "mail.send_from_unfamiliar", "Email sent from an unfamiliar source", "high" if fraud else "medium", "impact",
            user, events[0].timestamp,
            f"{len(events)} message(s) sent from {_ip_label(ctx, ip)}"
            + (f", including payment-related subjects: {'; '.join(fraud[:3])}." if fraud else "."),
            [e.event_id for e in events], [ip], {"messages": len(events), "payment_subjects": fraud},
        )


# ------------------------------------------------------------------- endpoint

_ENDPOINT_SEVERITY = {"critical": "high", "high": "high", "medium": "medium", "low": "low", "informational": "info"}


@detection(
    "endpoint.hayabusa", "Windows event log detection (Hayabusa)", "execution", (Source.ENDPOINT,),
    "Hayabusa Sigma alerts from a host's event logs, grouped per host and rule. Critical and high become high, "
    "medium stays medium; informational alerts are kept as context only.",
)
def _hayabusa(ctx: Context):
    alerts = [e for e in ctx.by_source(Source.ENDPOINT) if e.details.get("level") in ("critical", "high", "medium", "low")]
    for (host, title), events in _group(alerts, lambda e: (e.details.get("host"), e.operation)).items():
        level = max((e.details.get("level") for e in events), key=lambda lv: ["low", "medium", "high", "critical"].index(lv))
        tactics = sorted({t for e in events for t in e.details.get("tactics", [])},
                         key=lambda t: PHASES.index(t) if t in PHASES else len(PHASES))
        known = [t for t in tactics if t in PHASES]
        phase = known[-1] if known else "execution"  # the furthest kill-chain stage the alert shows
        users = sorted({e.user for e in events if e.user})
        yield Finding(
            "endpoint.hayabusa", title, _ENDPOINT_SEVERITY[level], phase, f"host:{host}", events[0].timestamp,
            f"{len(events)} {level} alert(s) '{title}' on {host}"
            + (f" involving {', '.join(users[:3])}" if users else "")
            + (f" ({', '.join(tactics)})" if tactics else "") + ".",
            [e.event_id for e in events][:200], sorted({e.ip for e in events if e.ip}),
            {"host": host, "level": level, "tactics": tactics, "users": users, "rule_file": events[0].details.get("rule_file")},
        )


# ------------------------------------------------------------------ the click


@detection(
    "web.phishing_click", "Visit to a phishing sign-in page", "initial_access", (Source.WEB,),
    "A visit, in browser history or proxy or DNS logs, to a sign-in page on a host that isn't an identity provider's, "
    "with another sign of phishing (free hosting, a lookalike name, a bare IP, a shortener or the user's address in "
    "the URL). High when an unfamiliar sign-in to the same account follows within six hours, low otherwise.",
)
def _phishing_click(ctx: Context):
    signins = defaultdict(list)
    for event in ctx.signins():
        if event.success is not False and event.user:
            signins[event.user].append(event)
    for user, visits in _group([e for e in ctx.by_source(Source.WEB) if e.user], lambda e: e.user).items():
        candidates: dict[str, list[tuple[Event, dict[str, str]]]] = defaultdict(list)
        for index, visit in enumerate(visits):
            found = click.signals(visit, user, ctx.tenant_domains, visits[max(0, index - 20):index])
            if click.is_candidate(found):
                candidates[str(visit.details.get("host"))].append((visit, found))
        for host, hits in candidates.items():
            visit, found, follow = hits[0][0], hits[0][1], None
            for candidate, reasons in hits:
                follow = next((s for s in signins.get(user, [])
                               if candidate.timestamp < s.timestamp <= candidate.timestamp + click.WINDOW
                               and _actor_signal(ctx, s, at_the_time=True)[0]
                               and not ctx.baseline.known_device(s)
                               and not ctx.baseline.familiar_source(user, s.ip)), None)  # e.g. the phone's carrier
                if follow:
                    visit, found = candidate, reasons
                    break
            facts = click.facts(visit, found)
            if follow:
                minutes = int((follow.timestamp - visit.timestamp).total_seconds() // 60)
                facts.update(followed_by=follow.event_id, signin_ip=follow.ip, minutes_before_signin=minutes)
            via = [e.event_id for e in visits if visit.timestamp - click.REDIRECT_GAP <= e.timestamp < visit.timestamp
                   and click.is_shortener(str(e.details.get("host") or ""))] if "redirect" in found else []
            same = via + [visit.event_id] + [e.event_id for e in visits
                                             if str(e.details.get("host") or "") == host and e is not visit]
            yield Finding(
                "web.phishing_click", "Visit to a phishing sign-in page", "high" if follow else "low", "initial_access",
                user, visit.timestamp,
                f"Visited {host} ({'; '.join(facts['reasons'])})"
                + (f", {facts['minutes_before_signin']} minutes before a sign-in from {_ip_label(ctx, follow.ip)}."
                   if follow else ". No unfamiliar sign-in followed it."),
                same[:20], [], facts,
            )


# -------------------------------------------------------------------- helpers


# ---------------------------------------------------------------- blast radius

PIVOT = Detection(
    "pivot.shared_infrastructure", "Activity from infrastructure already tied to the attacker", "initial_access",
    (Source.ENTRA_SIGNIN, Source.UNIFIED_AUDIT_LOG),
    lambda ctx: [],
    "Second pass after the per-account verdicts: any other account that signed in from, or was used from, an IP "
    "confirmed as attacker infrastructure on a compromised account, or that an attacker-linked OAuth app read.",
)


def pivot(ctx: Context, ips: dict[str, str], app_ids: dict[str, str], compromised: set[str]) -> list[Finding]:
    """Findings for accounts outside ``compromised`` that touch the attacker's IPs or apps.

    ``ips`` and ``app_ids`` map each indicator to the account it was confirmed on.
    """
    findings: list[Finding] = []
    linked = [e for e in ctx.events if e.user and e.user not in compromised and not e.user.startswith("host:")
              and ((e.ip in ips and e.success is not False) or str(e.details.get("app_id") or "").lower() in app_ids)]
    for (user, key), events in _group(linked, lambda e: (e.user, e.ip if e.ip in ips else "app:" + str(e.details.get("app_id")).lower())).items():
        if key.startswith("app:"):
            app_id = key[4:]
            first = events[0]
            findings.append(Finding(
                PIVOT.id, PIVOT.title, "high", "collection", user, first.timestamp,
                f"{len(events)} operation(s) on this account by OAuth app {app_id}, the app the attacker used on "
                f"{app_ids[app_id]}.",
                [e.event_id for e in events][:50], [], {"app_id": app_id, "linked_to": app_ids[app_id]},
            ))
            continue
        ip = key
        if ctx.baseline.familiar_source(user, ip):
            continue
        signins = [e for e in events if e.source in SIGNIN_SOURCES and e.success]
        other = [e for e in events if e.source not in SIGNIN_SOURCES]
        first = events[0]
        what = []
        if signins:
            what.append(f"{len(signins)} successful sign-in(s)")
        if other:
            what.append(f"{len(other)} other operation(s)")
        findings.append(Finding(
            PIVOT.id, PIVOT.title, "high", "initial_access", user, first.timestamp,
            f"{' and '.join(what)} from {_ip_label(ctx, ip)}, the attacker's infrastructure on {ips[ip]}.",
            [e.event_id for e in (signins + other)][:50], [ip], {"linked_to": ips[ip], "signins": len(signins), "operations": len(other)},
        ))
    return findings


def _group(events: Iterable[Event], key: Callable[[Event], Any]) -> dict[Any, list[Event]]:
    groups: dict[Any, list[Event]] = defaultdict(list)
    for event in events:
        groups[key(event)].append(event)
    return {k: sorted(v, key=lambda e: e.timestamp) for k, v in groups.items()}


def _bursts(events: list[Event], window: timedelta, threshold: int) -> list[list[Event]]:
    """Non-overlapping maximal runs where ``threshold`` events fit inside ``window``."""
    result, start = [], 0
    while start < len(events):
        end = start
        while end + 1 < len(events) and events[end + 1].timestamp - events[start].timestamp <= window:
            end += 1
        if end - start + 1 >= threshold:
            # extend the run while events keep arriving within the window of the previous one
            while end + 1 < len(events) and events[end + 1].timestamp - events[end].timestamp <= window:
                end += 1
            result.append(events[start : end + 1])
            start = end + 1
        else:
            start += 1
    return result


def _minutes(start: datetime, end: datetime) -> int:
    return max(1, round((end - start).total_seconds() / 60))


def _missing(item: Detection, present: set[Source]) -> list[str] | None:
    """The log sources a detection lacks, or None when it doesn't apply to this evidence's platforms.

    A sign-in need is met by any platform's sign-in log. A check built on one platform's logs (the Unified
    Audit Log, say) doesn't apply to evidence from another platform, so it's left out rather than listed as
    unable to run.
    """
    platforms = set(platforms_of(present))
    owners = {platform_of(source) for source in item.needs if source not in SIGNIN_SOURCES}
    if owners and None not in owners and not owners & platforms:
        return None
    missing = []
    for source in item.needs:
        met = bool(present & SIGNIN_SOURCES) if source in SIGNIN_SOURCES else source in present
        if not met:
            missing.append(source.value)
    return missing


def unrunnable(events: list[Event]) -> list[dict]:
    """The detections that can't run on these events, with the log sources they lack."""
    present = {event.source for event in events}
    skipped = []
    for item in DETECTIONS:
        missing = _missing(item, present)
        if missing:
            skipped.append({"detection": item.id, "title": item.title, "missing_sources": missing})
    return skipped


# The late-2026 checks register themselves in the same pack.
from casezero import campaign  # noqa: E402,F401


def run_all(events: list[Event], baseline: Baseline, tenant_domains: set[str]) -> tuple[list[Finding], list[dict]]:
    """Run every detection. Returns findings and the detections that could not run."""
    return run_extra(DETECTIONS, events, baseline, tenant_domains)


def run_extra(items: list[Detection], events: list[Event], baseline: Baseline,
              tenant_domains: set[str]) -> tuple[list[Finding], list[dict]]:
    """Run the given detections (the built-in pack, or a team's custom checks)."""
    ctx = Context(events=events, baseline=baseline, tenant_domains={d.lower() for d in tenant_domains})
    present = {event.source for event in events}
    findings: list[Finding] = []
    skipped = []
    for item in items:
        missing = _missing(item, present)
        if missing is None:
            continue
        if missing:
            skipped.append({"detection": item.id, "title": item.title, "missing_sources": missing})
            continue
        findings.extend(item.run(ctx))
    findings.sort(key=lambda f: (f.timestamp, -SEVERITY_ORDER[f.severity], f.detection))
    return findings, skipped
