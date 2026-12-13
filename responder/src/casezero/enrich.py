"""Offline IP context: ASN, organization, country and whether it is hosting.

Nothing here calls the network. Context comes from, in order of preference:

1. an explicit override file (``{"ip": {"asn":..., "org":..., "country":..., "hosting":...}}``),
2. the tenant's own Entra sign-in logs, which already carry country and,
   in beta exports, the autonomous system number for each IP,
3. an optional iptoasn.com style TSV (``range_start range_end asn country org``),
   which is public domain and can be downloaded once and kept offline.

Hosting is decided by a curated list of cloud, VPS and VPN ASNs plus
organization keywords. Unknown stays unknown: callers must treat ``None`` as
"cannot tell", never as "residential".
"""

from __future__ import annotations

import bisect
import ipaddress
import json
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from casezero.model import SIGNIN_SOURCES, Event

# Cloud, VPS, CDN-egress and VPN providers that commonly front phishing kits
# and token replay. Residential ISPs never appear here.
HOSTING_ASNS: dict[int, str] = {
    16509: "Amazon AWS", 14618: "Amazon AWS", 8075: "Microsoft Azure", 8068: "Microsoft",
    396982: "Google Cloud", 15169: "Google", 14061: "DigitalOcean", 16276: "OVH", 24940: "Hetzner",
    63949: "Akamai Linode", 20473: "Vultr/Choopa", 9009: "M247", 51167: "Contabo", 60781: "LeaseWeb",
    16265: "LeaseWeb", 12876: "Scaleway", 132203: "Tencent Cloud", 45102: "Alibaba Cloud",
    31898: "Oracle Cloud", 13335: "Cloudflare (incl. WARP)", 60068: "Datacamp/CDN77", 8560: "IONOS",
    203020: "HostRoyale", 40676: "Psychz", 8100: "QuadraNet", 62240: "Clouvider", 21859: "Zenlayer",
    36352: "ColoCrossing", 212238: "Datacamp", 3223: "Voxility", 206092: "IPXO",
    197540: "netcup", 49981: "WorldStream", 46562: "Performive", 53667: "FranTech/BuyVM",
    399629: "BL Networks", 35916: "MULTACOM", 30633: "Leaseweb USA", 136787: "TEFINCOM (NordVPN)",
    25369: "Hydra Communications", 44477: "Stark Industries", 209588: "Flyservers",
}
HOSTING_WORDS = ("hosting", "host ", "cloud", "server", "vps", "datacenter", "data center", "colo", "vpn", "proxy")


@dataclass(frozen=True, slots=True)
class IpInfo:
    ip: str
    asn: int | None = None
    org: str | None = None
    country: str | None = None
    hosting: bool | None = None
    private: bool = False
    source: str = "unknown"  # override, signin_logs, ip_db, unknown

    def label(self) -> str:
        parts = [self.ip]
        if self.org or self.asn:
            parts.append(f"{self.org} (AS{self.asn})" if self.org and self.asn else self.org or f"AS{self.asn}")
        if self.country:
            parts.append(self.country)
        if self.hosting:
            parts.append("hosting/VPN")
        return ", ".join(parts)


def _is_hosting(asn: int | None, org: str | None) -> bool | None:
    if asn is not None and asn in HOSTING_ASNS:
        return True
    if org:
        lowered = f"{org.lower()} "
        if any(word in lowered for word in HOSTING_WORDS):
            return True
    if asn is None and org is None:
        return None
    return False


def _as_int(value: Any) -> int | None:
    try:
        number = int(str(value).upper().removeprefix("AS"))
    except (TypeError, ValueError):
        return None
    return number if number > 0 else None


# Internal ranges only. The ipaddress module's is_private also covers the
# RFC 5737 documentation ranges, which synthetic tenants use as public space.
_INTERNAL = tuple(
    ipaddress.ip_network(net)
    for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
                "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10")
)


class IpDatabase:
    """Range lookup over an iptoasn-style TSV, IPv4 and IPv6."""

    def __init__(self, rows: Iterable[tuple[int, int, int, str | None, str | None]]):
        self._rows = sorted(rows)
        self._starts = [row[0] for row in self._rows]

    @classmethod
    def load(cls, path: Path) -> "IpDatabase":
        rows = []
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                parts = line.rstrip("\n").split("\t")
                if len(parts) < 5:
                    continue
                try:
                    start = int(ipaddress.ip_address(parts[0]))
                    end = int(ipaddress.ip_address(parts[1]))
                except ValueError:
                    continue
                asn = _as_int(parts[2])
                if asn is None:
                    continue
                country = parts[3] if parts[3] not in ("", "None") else None
                org = parts[4] if parts[4] not in ("", "Not routed") else None
                rows.append((start, end, asn, country, org))
        return cls(rows)

    def lookup(self, ip: str) -> tuple[int, str | None, str | None] | None:
        try:
            value = int(ipaddress.ip_address(ip))
        except ValueError:
            return None
        index = bisect.bisect_right(self._starts, value) - 1
        if index < 0:
            return None
        start, end, asn, country, org = self._rows[index]
        return (asn, country, org) if start <= value <= end else None


class Enricher:
    def __init__(
        self,
        events: list[Event],
        overrides: dict[str, dict[str, Any]] | None = None,
        ip_db: IpDatabase | None = None,
    ):
        self._overrides = overrides or {}
        self._db = ip_db
        self._from_logs = self._learn_from_signins(events)
        self._cache: dict[str, IpInfo] = {}

    @staticmethod
    def _learn_from_signins(events: list[Event]) -> dict[str, tuple[int | None, str | None]]:
        countries: dict[str, Counter[str]] = defaultdict(Counter)
        asns: dict[str, Counter[int]] = defaultdict(Counter)
        for event in events:
            if event.source not in SIGNIN_SOURCES or not event.ip:
                continue
            if event.country:
                countries[event.ip][event.country] += 1
            asn = _as_int(event.details.get("asn"))
            if asn:
                asns[event.ip][asn] += 1
        learned = {}
        for ip in set(countries) | set(asns):
            country = countries[ip].most_common(1)[0][0] if countries[ip] else None
            asn = asns[ip].most_common(1)[0][0] if asns[ip] else None
            learned[ip] = (asn, country)
        return learned

    def info(self, ip: str | None) -> IpInfo | None:
        if not ip:
            return None
        if ip in self._cache:
            return self._cache[ip]
        result = self._resolve(ip)
        self._cache[ip] = result
        return result

    def _resolve(self, ip: str) -> IpInfo:
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return IpInfo(ip=ip)
        if ip in self._overrides:
            data = self._overrides[ip]
            asn = _as_int(data.get("asn"))
            org = data.get("org")
            hosting = data.get("hosting")
            return IpInfo(
                ip=ip, asn=asn, org=org, country=data.get("country"),
                hosting=bool(hosting) if hosting is not None else _is_hosting(asn, org), source="override",
            )

        if any(address in network for network in _INTERNAL if network.version == address.version):
            return IpInfo(ip=ip, private=True, hosting=False, source="private")

        asn, country, org = None, None, None
        source = "unknown"
        if ip in self._from_logs:
            asn, country = self._from_logs[ip]
            source = "signin_logs"
        if self._db is not None:
            hit = self._db.lookup(ip)
            if hit:
                asn = asn or hit[0]
                country = country or hit[1]
                org = hit[2]
                source = "ip_db" if source == "unknown" else source
        if asn and not org:
            org = HOSTING_ASNS.get(asn)
        return IpInfo(ip=ip, asn=asn, org=org, country=country, hosting=_is_hosting(asn, org), source=source)


def load_overrides(path: Path) -> dict[str, dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict) and "ip_context" in data:  # accept a ground_truth.json directly
        data = data["ip_context"]
    if not isinstance(data, dict):
        raise ValueError("IP context file must be a JSON object keyed by IP address.")
    return {str(ip): value for ip, value in data.items() if isinstance(value, dict)}
