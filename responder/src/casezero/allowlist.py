"""Tuning that stays auditable: known networks, planned travel and sanctioned automation.

An allowlist never deletes a finding. A finding it matches moves out of the
verdict and into the report's "Suppressed" section, together with the rule
that matched and the reason the analyst wrote for it. Anyone reading the
report can see what was tuned out and why.

File format (TOML):

    [[network]]                      # company VPN, office egress, known partner
    reason = "Company VPN egress"
    cidrs = ["203.0.113.0/24"]       # and/or
    asns = [64500]
    users = ["a@contoso.com"]        # optional: only for these accounts

    [[travel]]                       # a trip someone told you about
    reason = "Sales trip to Lisbon"
    users = ["b@contoso.com"]
    countries = ["PT"]
    from = 2026-11-01                # inclusive
    to = 2026-11-07                  # inclusive

    [[automation]]                   # sanctioned scripts and integrations
    reason = "Nightly backup service"
    users = ["svc-backup@contoso.com"]   # and/or
    app_ids = ["00000000-0000-0000-0000-000000000000"]

Every rule kind also accepts `detections = ["signin.new_country", ...]` to
limit it to particular checks, and `expires = 2026-12-31` to cover only
activity before that date.
"""

from __future__ import annotations

import hashlib
import ipaddress
import tomllib
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta, timezone
from pathlib import Path
from typing import Any

from casezero.detections import Finding
from casezero.enrich import Enricher
from casezero.model import Event

KINDS = ("network", "travel", "automation")
MAX_RULES = 1000
_ALLOWED_KEYS = {
    "network": {"reason", "cidrs", "asns", "users", "detections", "expires"},
    "travel": {"reason", "users", "countries", "from", "to", "detections", "expires"},
    "automation": {"reason", "users", "app_ids", "detections", "expires"},
}


@dataclass(frozen=True)
class Rule:
    id: str
    kind: str
    reason: str
    users: frozenset[str] = frozenset()
    detections: frozenset[str] = frozenset()
    networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    asns: frozenset[int] = frozenset()
    countries: frozenset[str] = frozenset()
    start: datetime | None = None
    end: datetime | None = None
    app_ids: frozenset[str] = frozenset()
    expires: datetime | None = None

    def describe(self) -> str:
        bits = []
        if self.networks:
            bits.append(", ".join(str(n) for n in self.networks))
        if self.asns:
            bits.append(", ".join(f"AS{a}" for a in sorted(self.asns)))
        if self.countries:
            bits.append(", ".join(sorted(self.countries)))
        if self.start and self.end:
            bits.append(f"{self.start.date().isoformat()} to {(self.end - timedelta(days=1)).date().isoformat()}")
        if self.app_ids:
            bits.append("apps " + ", ".join(sorted(self.app_ids)))
        if self.users:
            bits.append("for " + ", ".join(sorted(self.users)))
        if self.detections:
            bits.append("only " + ", ".join(sorted(self.detections)))
        if self.expires:
            bits.append(f"until {(self.expires - timedelta(days=1)).date().isoformat()}")
        return "; ".join(bits)


@dataclass
class Allowlist:
    rules: list[Rule] = field(default_factory=list)
    sha256: str | None = None
    path: str | None = None

    def summary(self) -> dict[str, Any]:
        return {
            "file": self.path,
            "sha256": self.sha256,
            "rules": [{"id": r.id, "kind": r.kind, "reason": r.reason, "scope": r.describe()} for r in self.rules],
        }

    def match(self, finding: Finding, by_id: dict[str, Event], enricher: Enricher) -> Rule | None:
        for rule in self.rules:
            if rule.detections and finding.detection not in rule.detections:
                continue
            if rule.users and (finding.user or "") not in rule.users:
                continue
            if rule.expires and finding.timestamp >= rule.expires:
                continue
            if _matches(rule, finding, by_id, enricher):
                return rule
        return None


def _finding_ips(finding: Finding, by_id: dict[str, Event]) -> list[str]:
    ips = list(finding.ips)
    if not ips:
        ips = [by_id[i].ip for i in finding.evidence if i in by_id and by_id[i].ip]
    return sorted(set(ips))


def _matches(rule: Rule, finding: Finding, by_id: dict[str, Event], enricher: Enricher) -> bool:
    if rule.kind == "network":
        ips = _finding_ips(finding, by_id)
        return bool(ips) and all(_in_network(rule, ip, enricher) for ip in ips)
    if rule.kind == "travel":
        if not rule.users or not (rule.start and rule.end and rule.start <= finding.timestamp < rule.end):
            return False
        ips = _finding_ips(finding, by_id)
        if not ips:
            return False
        countries = {(enricher.info(ip).country if enricher.info(ip) else None) for ip in ips}
        return None not in countries and countries <= rule.countries
    if rule.kind == "automation":
        if rule.users and not rule.app_ids:
            return True  # the user filter above already matched
        apps = {str(finding.facts.get("app_id") or "").lower()} | {
            str(by_id[i].details.get("app_id") or "").lower() for i in finding.evidence if i in by_id
        }
        return bool(apps & rule.app_ids)
    return False


def _in_network(rule: Rule, ip: str, enricher: Enricher) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if any(address in network for network in rule.networks):
        return True
    info = enricher.info(ip)
    return bool(info and info.asn is not None and info.asn in rule.asns)


def _strings(value: Any, where: str, key: str, lower: bool = True) -> frozenset[str]:
    if value is None:
        return frozenset()
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
        raise ValueError(f"{where}: '{key}' must be a list of non-empty strings")
    return frozenset(v.strip().lower() if lower else v.strip() for v in value)


def _day(value: Any, where: str, key: str) -> datetime:
    if isinstance(value, datetime):
        value = value.date()
    if isinstance(value, str):
        try:
            value = date.fromisoformat(value)
        except ValueError:
            raise ValueError(f"{where}: '{key}' must be a date like 2026-11-01") from None
    if not isinstance(value, date):
        raise ValueError(f"{where}: '{key}' must be a date like 2026-11-01")
    return datetime.combine(value, time.min, tzinfo=timezone.utc)


def parse(data: dict[str, Any]) -> list[Rule]:
    unknown = set(data) - set(KINDS)
    if unknown:
        raise ValueError(f"allowlist: unknown section(s) {', '.join(sorted(unknown))}; use {', '.join(KINDS)}")
    rules: list[Rule] = []
    for kind in KINDS:
        entries = data.get(kind, [])
        if not isinstance(entries, list):
            raise ValueError(f"allowlist: write [[{kind}]] entries, not a [{kind}] table")
        for index, raw in enumerate(entries, start=1):
            where = f"allowlist {kind} #{index}"
            if not isinstance(raw, dict):
                raise ValueError(f"{where}: must be a table")
            extra = set(raw) - _ALLOWED_KEYS[kind]
            if extra:
                raise ValueError(f"{where}: unknown key(s) {', '.join(sorted(extra))}")
            reason = raw.get("reason")
            if not isinstance(reason, str) or not reason.strip():
                raise ValueError(f"{where}: every rule needs a 'reason', so the report can say why it was tuned")
            common = {
                "id": f"{kind}-{index}",
                "kind": kind,
                "reason": reason.strip()[:300],
                "users": _strings(raw.get("users"), where, "users"),
                "detections": _strings(raw.get("detections"), where, "detections"),
                "expires": _day(raw["expires"], where, "expires") + timedelta(days=1) if "expires" in raw else None,
            }
            if kind == "network":
                networks = []
                for cidr in raw.get("cidrs", []) or []:
                    try:
                        networks.append(ipaddress.ip_network(str(cidr), strict=False))
                    except ValueError:
                        raise ValueError(f"{where}: '{cidr}' is not a valid network") from None
                    if networks[-1].prefixlen == 0:
                        raise ValueError(f"{where}: '{cidr}' would allow every address")
                asns = raw.get("asns", []) or []
                if not isinstance(asns, list) or not all(isinstance(a, int) and not isinstance(a, bool) and a > 0 for a in asns):
                    raise ValueError(f"{where}: 'asns' must be a list of AS numbers")
                if not networks and not asns:
                    raise ValueError(f"{where}: give 'cidrs' or 'asns'")
                rules.append(Rule(networks=tuple(networks), asns=frozenset(asns), **common))
            elif kind == "travel":
                if not common["users"]:
                    raise ValueError(f"{where}: travel rules need 'users'")
                countries = frozenset(c.upper() for c in _strings(raw.get("countries"), where, "countries", lower=False))
                if not countries:
                    raise ValueError(f"{where}: travel rules need 'countries'")
                if "from" not in raw or "to" not in raw:
                    raise ValueError(f"{where}: travel rules need 'from' and 'to' dates")
                start = _day(raw["from"], where, "from")
                end = _day(raw["to"], where, "to") + timedelta(days=1)
                if end <= start:
                    raise ValueError(f"{where}: 'to' is before 'from'")
                if end - start > timedelta(days=366):
                    raise ValueError(f"{where}: a travel window can be at most a year")
                rules.append(Rule(countries=countries, start=start, end=end, **common))
            else:
                app_ids = _strings(raw.get("app_ids"), where, "app_ids")
                if not common["users"] and not app_ids:
                    raise ValueError(f"{where}: automation rules need 'users' or 'app_ids'")
                rules.append(Rule(app_ids=app_ids, **common))
            if len(rules) > MAX_RULES:
                raise ValueError(f"allowlist: more than {MAX_RULES} rules")
    return rules


def load(path: Path) -> Allowlist:
    raw = path.read_bytes()
    if len(raw) > 1024 * 1024:
        raise ValueError("allowlist: file is larger than 1 MiB")
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ValueError(f"allowlist: {exc}") from None
    return Allowlist(rules=parse(data), sha256=hashlib.sha256(raw).hexdigest(), path=path.name)
