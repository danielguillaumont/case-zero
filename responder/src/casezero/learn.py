"""Behaviour profiles, sessions and sequences learned from the tenant's own logs.

Rules catch what someone has seen before. This module learns what is normal
in *this* tenant and measures how surprising each event and each session is,
in bits, with the features that drove the score. Everything is counted from
the evidence itself: no model is downloaded, nothing leaves the machine.

* **Profiles.** For each user: hour of day, network, country, browser or
  client, application and kind of action. Counts are smoothed toward the
  whole tenant, so a user with little history borrows from their peers
  instead of making everything look new.
* **Sessions.** A user's events from one address with no gap over 30 minutes.
* **Sequences.** A first-order Markov model of kinds of action, learned from
  every session in the tenant. A sign-in followed within minutes by a new
  inbox rule and bulk mail reading is a chain this tenant rarely produces.

The scores order and explain. They never add, remove or change a finding:
leads are listed separately, for a person to look at.
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from casezero.baseline import ua_family
from casezero.enrich import Enricher
from casezero.model import SIGNIN_SOURCES, Event, Source

ALPHA = 4.0  # how many of the user's own events the tenant's habits are worth
SESSION_GAP = timedelta(minutes=30)
FEATURES = ("hour", "network", "country", "client", "app", "action")
LABELS = {"hour": "time of day (UTC)", "network": "network", "country": "country", "client": "browser or client",
          "app": "application", "action": "kind of action"}
LEAD_LIMIT = 8
LEAD_MIN_BITS = 14.0  # a session must be this surprising, in bits, to be a lead


def action(event: Event) -> str:
    """A coarse kind of action, comparable across logs."""
    op = (event.operation or "").lower()
    if event.source in SIGNIN_SOURCES:
        return "sign-in failed" if event.success is False else "sign-in"
    if event.source is Source.WEB:
        return "web visit"
    if event.source is Source.MESSAGE_TRACE:
        return "mail delivered"
    if event.source is Source.MAILBOX_STATE:
        return "mailbox state"
    if event.source is Source.GRAPH_ACTIVITY:
        return "graph call"
    if "inboxrule" in op or op == "updateinboxrules":
        return "inbox rule"
    if op in ("mailitemsaccessed", "messagebind"):
        return "mail read"
    if op in ("send", "sendas", "sendonbehalf"):
        return "mail sent"
    if op.startswith(("set-mailbox", "set-ownermailbox")) or "forward" in op:
        return "mailbox settings"
    if op.startswith(("file", "page")):
        return "file"
    if "sharing" in op or "anonymouslink" in op or "link" in op:
        return "sharing"
    if "consent" in op or "oauth2permissiongrant" in op:
        return "app consent"
    if "security info" in op or "authentication method" in op or "factor" in op or "mfa" in op:
        return "mfa change"
    if "role" in op or "admin" in op:
        return "admin role"
    if "application" in op or "service principal" in op:
        return "app change"
    if "device" in op:
        return "device"
    if "connector" in op or "transportrule" in op or "remotedomain" in op or "flow" in op:
        return "mail flow"
    if "audit" in op:
        return "audit settings"
    if "delete" in op or "softdelete" in op or "harddelete" in op or "movetodeleteditems" in op:
        return "mail deleted"
    return f"{event.source.value} other"


def features(event: Event, enricher: Enricher) -> dict[str, str]:
    info = enricher.info(event.ip)
    values = {"hour": f"{event.timestamp.hour // 3 * 3:02d}-{event.timestamp.hour // 3 * 3 + 3:02d}h",
              "action": action(event)}
    if info and info.asn:
        values["network"] = f"AS{info.asn}"
    country = event.country or (info.country if info else None)
    if country:
        values["country"] = country
    if event.source in SIGNIN_SOURCES:
        family = ua_family(event.user_agent)
        if family:
            values["client"] = family
        if event.application:
            values["app"] = event.application
    return values


@dataclass
class Session:
    user: str
    ip: str | None
    events: list[Event] = field(default_factory=list)

    @property
    def start(self):
        return self.events[0].timestamp

    @property
    def end(self):
        return self.events[-1].timestamp


class Profiles:
    """Smoothed per-user and tenant-wide frequencies of each feature."""

    def __init__(self, events: list[Event], enricher: Enricher):
        self.enricher = enricher
        self.user_counts: dict[str, dict[str, Counter]] = defaultdict(lambda: defaultdict(Counter))
        self.user_totals: dict[str, Counter] = defaultdict(Counter)
        self.tenant_counts: dict[str, Counter] = defaultdict(Counter)
        self.tenant_totals: Counter = Counter()
        self._features: dict[str, dict[str, str]] = {}
        self._probability: dict[tuple[str, str, str], float] = {}
        for event in events:
            if not event.user or event.source in (Source.WEB, Source.GRAPH_ACTIVITY):
                continue
            values = features(event, enricher)
            self._features[event.event_id] = values
            for name, value in values.items():
                self.user_counts[event.user][name][value] += 1
                self.user_totals[event.user][name] += 1
                self.tenant_counts[name][value] += 1
                self.tenant_totals[name] += 1

    def features_of(self, event: Event) -> dict[str, str]:
        return self._features.get(event.event_id) or features(event, self.enricher)

    def probability(self, user: str, name: str, value: str) -> float:
        key = (user, name, value)
        cached = self._probability.get(key)
        if cached is None:
            cached = self._probability[key] = self._compute(user, name, value)
        return cached

    def _compute(self, user: str, name: str, value: str) -> float:
        vocabulary = len(self.tenant_counts[name]) + 1
        tenant = (self.tenant_counts[name][value] + 1) / (self.tenant_totals[name] + vocabulary)
        own = self.user_counts[user][name][value] if user in self.user_counts else 0
        total = self.user_totals[user][name] if user in self.user_totals else 0
        return (own + ALPHA * tenant) / (total + ALPHA)

    def surprise(self, event: Event) -> dict[str, float]:
        """Bits of surprise per feature: -log2 of how often this user (smoothed toward the tenant) shows it."""
        if not event.user:
            return {}
        return {name: -math.log2(self.probability(event.user, name, value))
                for name, value in self.features_of(event).items()}


def sessions(events: list[Event]) -> list[Session]:
    """Group each user's events by address, splitting on a gap of more than 30 minutes."""
    open_sessions: dict[tuple[str, str | None], Session] = {}
    done: list[Session] = []
    for event in events:
        if not event.user or event.source in (Source.WEB, Source.MESSAGE_TRACE, Source.MAILBOX_STATE, Source.GRAPH_ACTIVITY):
            continue
        key = (event.user, event.ip)
        current = open_sessions.get(key)
        if current is not None and event.timestamp - current.end > SESSION_GAP:
            done.append(current)
            current = None
        if current is None:
            current = open_sessions[key] = Session(event.user, event.ip)
        current.events.append(event)
    done.extend(open_sessions.values())
    done.sort(key=lambda s: (s.start, s.user, s.ip or ""))
    return done


def _chain(session: Session) -> list[str]:
    chain: list[str] = []
    for event in session.events:
        kind = action(event)
        if not chain or chain[-1] != kind:
            chain.append(kind)
    return ["start", *chain]


class Sequences:
    """First-order transitions between kinds of action, learned from every session in the tenant."""

    def __init__(self, all_sessions: list[Session]):
        self.pairs: Counter = Counter()
        self.froms: Counter = Counter()
        self.kinds: set[str] = set()
        for session in all_sessions:
            chain = _chain(session)
            self.kinds.update(chain)
            for a, b in zip(chain, chain[1:]):
                self.pairs[(a, b)] += 1
                self.froms[a] += 1

    def bits(self, a: str, b: str) -> float:
        return -math.log2((self.pairs[(a, b)] + 0.5) / (self.froms[a] + 0.5 * (len(self.kinds) + 1)))

    def surprise(self, session: Session) -> tuple[float, list[tuple[str, str, float]]]:
        chain = _chain(session)
        steps = [(a, b, self.bits(a, b)) for a, b in zip(chain, chain[1:])]
        seen: set[tuple[str, str]] = set()
        total = 0.0
        for a, b, bits in steps:
            if (a, b) not in seen:
                seen.add((a, b))
                total += bits
        return total, sorted(steps, key=lambda s: -s[2])[:3]


def _fmt(when) -> str:
    return when.isoformat().replace("+00:00", "Z")


class Learner:
    """Profiles, sessions and sequences for one case."""

    def __init__(self, events: list[Event], enricher: Enricher):
        self.profiles = Profiles(events, enricher)
        self.sessions = sessions(events)
        self.sequences = Sequences(self.sessions)
        self._session_of: dict[str, Session] = {e.event_id: s for s in self.sessions for e in s.events}
        self._user_mean: dict[str, float] = {}
        self._scores: dict[int, dict[str, Any]] = {}
        self._session_bits: dict[int, tuple[float, dict[str, tuple[str, float]]]] = {}
        self._combo_bits: dict[tuple[str, tuple[tuple[str, str], ...]], float] = {}
        totals: dict[str, list[float]] = defaultdict(list)
        for session in self.sessions:
            totals[session.user].append(self._profile_bits(session)[0])
        for user, values in totals.items():
            self._user_mean[user] = sum(values) / len(values)

    def _profile_bits(self, session: Session) -> tuple[float, dict[str, tuple[str, float]]]:
        """Surprise of the session's least usual event, and that event's top features."""
        cached = self._session_bits.get(id(session))
        if cached is not None:
            return cached
        best, best_event = 0.0, None
        for event in session.events:
            # The kind of action is scored by the sequence model; here, who, where and how.
            user, values = event.user, self.profiles.features_of(event)
            # Most events repeat a user's usual few combinations: score each combination once.
            key = (user, tuple(values.items()))
            score = self._combo_bits.get(key)
            if score is None:
                score = 0.0
                for name, value in values.items():
                    if name != "action":
                        score -= math.log2(self.profiles.probability(user, name, value))
                self._combo_bits[key] = score
            if score > best:
                best, best_event = score, event
        reasons = {}
        if best_event is not None:
            values = self.profiles.features_of(best_event)
            reasons = {k: (values[k], v) for k, v in self.profiles.surprise(best_event).items() if k != "action"}
        self._session_bits[id(session)] = (best, reasons)
        return best, reasons

    def session_of(self, event_id: str) -> Session | None:
        return self._session_of.get(event_id)

    def score(self, session: Session) -> dict[str, Any]:
        cached = self._scores.get(id(session))
        if cached is None:
            cached = self._scores[id(session)] = self._score(session)
        return cached

    def _score(self, session: Session) -> dict[str, Any]:
        profile_bits, reasons = self._profile_bits(session)
        chain_bits, steps = self.sequences.surprise(session)
        usual = self._user_mean.get(session.user, 0.0)
        excess = max(0.0, profile_bits - usual)
        return {
            "bits": round(excess + chain_bits / 2, 1),
            "profile_bits": round(profile_bits, 1),
            "usual_bits": round(usual, 1),
            "chain_bits": round(chain_bits, 1),
            "reasons": [{"feature": LABELS[name], "value": value, "bits": round(bits, 1)}
                        for name, (value, bits) in sorted(reasons.items(), key=lambda item: -item[1][1]) if bits >= 3][:4],
            "chain": [{"from": a, "to": b, "bits": round(bits, 1)} for a, b, bits in steps if bits >= 3],
        }

    def event_surprise(self, event_ids: list[str]) -> float:
        """The highest session score among the sessions these events belong to."""
        best = 0.0
        for event_id in event_ids:
            session = self._session_of.get(event_id)
            if session is not None:
                best = max(best, self.score(session)["bits"])
        return best

    def leads(self, cited: set[str], flagged_users: set[str]) -> list[dict[str, Any]]:
        """Sessions no finding cites that the profiles and sequences find very unusual."""
        found = []
        for session in self.sessions:
            if any(e.event_id in cited for e in session.events):
                continue
            if not any(e.success is not False for e in session.events):
                continue  # failed sign-ins alone are spray noise, summarised elsewhere
            scored = self.score(session)
            if scored["bits"] < LEAD_MIN_BITS or not (scored["reasons"] or scored["chain"]):
                continue
            kinds = Counter(action(e) for e in session.events)
            found.append({
                "user": session.user,
                "ip": session.ip,
                "start": _fmt(session.start),
                "end": _fmt(session.end),
                "events": len(session.events),
                "actions": dict(kinds.most_common(5)),
                "account_flagged": session.user in flagged_users,
                **scored,
                "evidence": [e.event_id for e in session.events][:20],
            })
        found.sort(key=lambda lead: (-lead["bits"], lead["start"]))
        return found[:LEAD_LIMIT]
