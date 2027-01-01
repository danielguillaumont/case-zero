"""Per-user "normal" from the logs themselves.

An attacker usually shows up on one or two days from one infrastructure; a
user's real IPs, devices and apps recur across many days. So an attribute is
*established* for a user when it recurs across days, or is shared across the
tenant (the office IP), and it is never established when it is hosting
infrastructure seen on a single day. That keeps one bad day from teaching
the baseline that the attacker is normal.
"""

from __future__ import annotations

import re
from functools import lru_cache
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta

from casezero.enrich import Enricher
from casezero.model import SIGNIN_SOURCES, Event, Source

MIN_DAYS = 2  # distinct days for a per-user attribute to count as normal
# ...and those days must span at least this long. Without it, an attacker
# session that crosses midnight UTC would look like two days of normal use.
MIN_SPAN = timedelta(hours=24)
TENANT_MIN_USERS = 3  # distinct users for a tenant-wide attribute to count as normal
ATTRIBUTES = ("ip", "asn", "country", "ua_family", "device")

_UA_RULES: tuple[tuple[str, str], ...] = (
    (r"^axios/", "axios (scripted)"),
    (r"python-requests|aiohttp|httpx|urllib", "Python HTTP library (scripted)"),
    (r"go-http-client", "Go HTTP client (scripted)"),
    (r"^curl/|^wget/", "curl/wget (scripted)"),
    (r"node-fetch|undici|okhttp", "HTTP library (scripted)"),
    (r"WindowsPowerShell|PowerShell/", "PowerShell"),
    (r"Outlook-iOS|Outlook-Android", "Outlook mobile"),
    (r"Microsoft Outlook|Microsoft Office/", "Outlook desktop"),
    (r"Edg/", "Edge"),
    (r"Firefox/", "Firefox"),
    (r"Chrome/", "Chrome"),
    (r"Safari/", "Safari"),
)
SCRIPTED_UA = re.compile(r"\(scripted\)$")


_UA_COMPILED = tuple((re.compile(pattern, re.IGNORECASE), family) for pattern, family in _UA_RULES)


@lru_cache(maxsize=8192)
def ua_family(user_agent: str | None) -> str | None:
    """The browser or client family; a tenant has a few hundred distinct user agents, so this is cached."""
    if not user_agent:
        return None
    for pattern, family in _UA_COMPILED:
        if pattern.search(user_agent):
            return family
    return user_agent.split("/", 1)[0][:48] or None


def is_scripted(user_agent: str | None) -> bool:
    family = ua_family(user_agent)
    return bool(family and SCRIPTED_UA.search(family))


@dataclass
class AttributeStats:
    days: set[date] = field(default_factory=set)
    count: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None

    def add(self, when: datetime) -> None:
        self.days.add(when.date())
        self.count += 1
        self.first_seen = when if self.first_seen is None or when < self.first_seen else self.first_seen
        self.last_seen = when if self.last_seen is None or when > self.last_seen else self.last_seen


def attributes_of(event: Event, enricher: Enricher) -> dict[str, str]:
    """The baseline-relevant attributes of one event, as strings."""
    values: dict[str, str] = {}
    info = enricher.info(event.ip)
    if event.ip:
        values["ip"] = event.ip
    if info and info.asn:
        values["asn"] = f"AS{info.asn}"
    country = event.country or (info.country if info else None)
    if country:
        values["country"] = country
    family = ua_family(event.user_agent)
    if family and event.source in SIGNIN_SOURCES:
        values["ua_family"] = family
    device = event.details.get("device_id")
    if device:
        values["device"] = str(device)
    return values


def _spans(stats: "AttributeStats") -> bool:
    return bool(stats.first_seen and stats.last_seen and stats.last_seen - stats.first_seen >= MIN_SPAN)


class Baseline:
    def __init__(self, events: list[Event], enricher: Enricher):
        self.enricher = enricher
        self.users: dict[str, dict[str, dict[str, AttributeStats]]] = defaultdict(
            lambda: {name: defaultdict(AttributeStats) for name in ATTRIBUTES}
        )
        self.tenant_users: dict[tuple[str, str], set[str]] = defaultdict(set)
        self.active_days: dict[str, set[date]] = defaultdict(set)
        for event in events:
            # Only successful activity teaches "normal"; failed sign-ins are
            # exactly what attackers generate. A Graph call comes from the app's
            # address, which may be a vendor's server rather than the user.
            if not event.user or event.success is False or event.source is Source.GRAPH_ACTIVITY:
                continue
            self.active_days[event.user].add(event.timestamp.date())
            for name, value in attributes_of(event, enricher).items():
                self.users[event.user][name][value].add(event.timestamp)
                self.tenant_users[(name, value)].add(event.user)

    def stats(self, user: str, attribute: str, value: str) -> AttributeStats | None:
        if user not in self.users:
            return None
        return self.users[user][attribute].get(value)

    def established(self, user: str | None, attribute: str, value: str | None, before: datetime | None = None) -> bool:
        """True when ``value`` is part of this user's (or the tenant's) normal.

        With ``before``, only use on earlier days counts for the user: was it normal *at that moment*? An
        attacker who returns the next day from the same address doesn't make the first visit look routine.
        """
        if not user or not value:
            return False
        if before is not None:
            stats = self.stats(user, attribute, value)
            days = {d for d in stats.days if d < before.date()} if stats else set()
            if len(days) >= MIN_DAYS and max(days) - min(days) >= timedelta(days=1):
                return True
            return len(self.tenant_users.get((attribute, value), ())) >= TENANT_MIN_USERS
        if attribute in ("ip", "asn"):
            ip_info = self._info_for(attribute, value, user)
            if ip_info is not None and ip_info.hosting:
                # Hosting infrastructure only counts as normal when it is
                # truly routine for this user, not a burst on one day.
                stats = self.stats(user, attribute, value)
                return bool(stats and len(stats.days) >= max(4, MIN_DAYS * 2) and _spans(stats))
        stats = self.stats(user, attribute, value)
        if stats and len(stats.days) >= MIN_DAYS and _spans(stats):
            return True
        return len(self.tenant_users.get((attribute, value), ())) >= TENANT_MIN_USERS

    def _info_for(self, attribute: str, value: str, user: str):
        if attribute == "ip":
            return self.enricher.info(value)
        for ip, stats in self.users[user]["ip"].items():
            info = self.enricher.info(ip)
            if info and info.asn and f"AS{info.asn}" == value:
                return info
        return None

    def known_device(self, event: Event, before: datetime | None = None) -> bool:
        """The sign-in carries a registered device ID that is part of this user's normal.

        A stolen session or password replayed from attacker infrastructure doesn't carry the victim's
        device ID; a user on a privacy VPN or a hotel network does. Primary refresh token theft from the
        device itself would, which is why this lowers severity rather than clearing a finding.
        """
        device = event.details.get("device_id")
        return bool(device) and self.established(event.user, "device", str(device), before)

    def routine(self, user: str | None, ip: str | None) -> bool:
        """The address is part of the user's routine: four or more days across the evidence, not hosting."""
        info = self.enricher.info(ip)
        stats = self.stats(user, "ip", ip) if user and ip else None
        return bool(stats and len(stats.days) >= 4 and _spans(stats) and not (info and info.hosting))

    def familiar_source(self, user: str | None, ip: str | None, before: datetime | None = None) -> bool:
        """True when ``ip`` is normal for the user, or is a new address on a
        network and country the user already uses (a home router whose lease
        changed). Hosting and VPN networks never get this benefit of the doubt.
        """
        if not ip:
            return False
        if self.established(user, "ip", ip, before):
            return True
        info = self.enricher.info(ip)
        if info is None or info.hosting is not False or not info.asn:
            return False
        same_network = self.established(user, "asn", f"AS{info.asn}", before)
        same_country = info.country is None or self.established(user, "country", info.country, before)
        return same_network and same_country

    def novel_attributes(self, event: Event) -> dict[str, str]:
        """Attributes of ``event`` that are not established for its user."""
        return {
            name: value
            for name, value in attributes_of(event, self.enricher).items()
            if not self.established(event.user, name, value)
        }

    def profile(self, user: str) -> dict[str, list[dict]]:
        """Established and unusual values per attribute, for the report."""
        result: dict[str, list[dict]] = {}
        for name in ATTRIBUTES:
            rows = []
            for value, stats in sorted(self.users.get(user, {}).get(name, {}).items(), key=lambda item: -item[1].count):
                rows.append(
                    {
                        "value": value,
                        "label": self.enricher.info(value).label() if name == "ip" and self.enricher.info(value) else value,
                        "days": len(stats.days),
                        "count": stats.count,
                        "first_seen": stats.first_seen.isoformat().replace("+00:00", "Z") if stats.first_seen else None,
                        "last_seen": stats.last_seen.isoformat().replace("+00:00", "Z") if stats.last_seen else None,
                        "established": self.established(user, name, value),
                    }
                )
            result[name] = rows
        return result
