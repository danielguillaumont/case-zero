"""Held-out variants: redraw the attacker's infrastructure, tooling, timing and naming per seed.

The base scenarios are fixed so the published dataset reproduces and the
tests can name exact values. That also makes them easy to overfit: a
detection could learn "192.0.2.10" or "axios/1.7.7" rather than the
behaviour. ``randomize`` rewrites the attacker's side of a generated tenant
after the fact, from its own random stream, so grading on held-out seeds
measures the behaviour. Benign activity, including the look-alikes, is left
alone.
"""

from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone
from typing import Any

BENIGN_IPS_PREFIX = ("198.51.100.", "203.0.113.50")

HOSTING_ORGS = [
    "Example Offshore VPS", "Example Budget Cloud", "Example Proxy Network", "Example Dedicated Servers",
    "Example Edge Compute", "Example Privacy VPN", "Example Colo Partners", "Example Bare Metal",
]
RESIDENTIAL_ORGS = ["Example Cable Co", "Example Mobile Data", "Example Fibre Home", "Example DSL Networks"]
COUNTRIES = ["CA", "NL", "DE", "US", "BR", "SG", "RU", "NG", "FR", "GB", "VN", "RO", "UA"]  # CA is the victims' own country: the hardest draw

# What a phishing kit or post-exploitation script presents. Browsers are in
# the pool on purpose: an AiTM proxy can relay the victim's own user agent.
TOOL_AGENTS = [
    "axios/{a}.{b}.{c}", "python-requests/2.{b}.{c}", "Go-http-client/{a}.1", "node-fetch/{a}.{b}.{c}",
    "okhttp/4.{b}.{c}", "python-httpx/0.{b}.{c}", "curl/8.{b}.{c}",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.{c} Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/1{b}0.0.0.0 Safari/537.36",
]
RULE_NAMES = [".", "..", "...", ",", ";", "a", "x", "-", "_", "RSS", "Archive", "Conversation sync", "Clean up"]


def _walk(value: Any, change) -> Any:
    if isinstance(value, dict):
        return {k: _walk(v, change) for k, v in value.items()}
    if isinstance(value, list):
        return [_walk(v, change) for v in value]
    return change(value)


def _replace_in_place(records: list[dict[str, Any]], mapping: dict[str, str]) -> None:
    for index, record in enumerate(records):
        records[index] = _walk(record, lambda v: mapping.get(v, v) if isinstance(v, str) else v)


def _parse(stamp: str) -> datetime:
    return datetime.strptime(stamp.rstrip("Z"), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)


def _shift(stamp: str, delta: timedelta) -> str:
    moved = (_parse(stamp) + delta).strftime("%Y-%m-%dT%H:%M:%S")
    return moved + "Z" if stamp.endswith("Z") else moved


def randomize(tenant, attack: dict[str, Any], ip_context: dict[str, dict[str, Any]], rng: random.Random) -> dict[str, Any]:
    """Rewrite the attacker's records in ``tenant`` and ``attack``; return the new IP context entries."""
    malicious = {i for ids in tenant.malicious.values() for i in ids}

    def is_bad(record: dict[str, Any]) -> bool:
        return (record.get("id") or record.get("Id") or record.get("RequestId")) in malicious

    # 1. Infrastructure: every non-tenant IP the attacker used gets a fresh
    # address and network, keeping whether it was hosting or residential.
    attacker_ips: list[str] = []
    for record in [*tenant.signins, *tenant.ual, *tenant.audit, *tenant.graph]:
        if not is_bad(record):
            continue
        actor = ((record.get("initiatedBy") or {}).get("user") or {})
        for ip in (record.get("ipAddress"), record.get("ClientIP"), record.get("IPAddress"), actor.get("ipAddress")):
            if ip and not ip.startswith(BENIGN_IPS_PREFIX) and ip not in attacker_ips:
                attacker_ips.append(ip)
    ip_map: dict[str, str] = {}
    context: dict[str, dict[str, Any]] = {}
    used: set[str] = set()
    for ip in attacker_ips:
        while True:
            new = f"198.{rng.randint(18, 19)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
            if new not in used:
                used.add(new)
                break
        # Kits increasingly route through residential proxies, so a third of
        # hosting addresses come back as consumer broadband.
        hosting = ip_context.get(ip, {}).get("hosting", True) and rng.random() >= 0.3
        ip_map[ip] = new
        context[new] = {"asn": rng.randint(65000, 65499),
                        "org": rng.choice(HOSTING_ORGS if hosting else RESIDENTIAL_ORGS),
                        "country": rng.choice(COUNTRIES), "hosting": hosting}

    # 2. Tooling: each distinct attacker user agent is redrawn from the pool.
    agents = sorted({r["userAgent"] for r in tenant.signins if is_bad(r) and r.get("userAgent")}
                    | {p["Value"] for r in tenant.ual if is_bad(r) for p in r.get("ExtendedProperties", [])
                       if p.get("Name") == "UserAgent"})
    benign_agents = {r.get("userAgent") for r in tenant.signins if not is_bad(r)}
    ua_map = {}
    for agent in agents:
        if agent in benign_agents:
            continue  # the attacker reused a normal client string; keep it normal
        ua_map[agent] = rng.choice(TOOL_AGENTS).format(a=rng.randint(1, 2), b=rng.randint(1, 9), c=rng.randint(0, 9))

    # 3. Naming: inbox rules get a new name from the pool.
    name_map = {}
    for record in tenant.ual:
        if is_bad(record) and record.get("Operation") in ("New-InboxRule", "Set-InboxRule"):
            for param in record.get("Parameters", []):
                if param.get("Name") == "Name" and param["Value"] not in name_map:
                    name_map[param["Value"]] = rng.choice(RULE_NAMES)

    # 4. Timing: the whole intrusion moves by up to two days and twelve hours,
    # keeping its own order, so after-hours and dwell assumptions get tested.
    delta = timedelta(days=rng.randint(-2, 2), hours=rng.randint(-12, 12), minutes=rng.randint(0, 59))
    if attack.get("keep_time"):  # the intrusion is anchored to something the victim did
        delta = timedelta(0)

    for records, key in ((tenant.signins, "createdDateTime"), (tenant.audit, "activityDateTime"), (tenant.ual, "CreationTime"),
                         (tenant.graph, "TimeGenerated")):
        for index, record in enumerate(records):
            if not is_bad(record):
                if any(ip in ip_map for ip in (record.get("ipAddress"), record.get("ClientIP"))):
                    records[index] = _walk(record, lambda v: ip_map.get(v, v) if isinstance(v, str) else v)
                continue
            record = _walk(record, lambda v: (ip_map.get(v) or ua_map.get(v) or v) if isinstance(v, str) else v)
            record[key] = _shift(record[key], delta)
            if record.get("ipAddress") in context:
                record["autonomousSystemNumber"] = context[record["ipAddress"]]["asn"]
                record["location"] = {"city": None, "countryOrRegion": context[record["ipAddress"]]["country"]}
            if record.get("Operation") in ("New-InboxRule", "Set-InboxRule"):
                for param in record.get("Parameters", []):
                    if param.get("Name") == "Name":
                        old = param["Value"]
                        param["Value"] = name_map[old]
                        if isinstance(record.get("ObjectId"), str) and record["ObjectId"].endswith("\\" + old):
                            record["ObjectId"] = record["ObjectId"][: -len(old)] + name_map[old]
            records[index] = record

    def fix_attack(value: Any) -> Any:
        if not isinstance(value, str):
            return value
        if value in ip_map:
            return ip_map[value]
        if value in ua_map:
            return ua_map[value]
        if len(value) == 20 and value[4] == "-" and value.endswith("Z"):
            try:
                return _shift(value, delta)
            except ValueError:
                return value
        return value

    attack.update(_walk(attack, fix_attack))
    attack["variant"] = {"ip_map": ip_map, "user_agents": ua_map, "rule_names": name_map,
                         "time_shift_minutes": int(delta.total_seconds() // 60)}
    return context


# ------------------------------------------------------------- evasive attacker

EVASIVE_ORGS = ["Example Cable Co", "Example Fibre Home", "Example Mobile Data", "Example DSL Networks"]
# Names a careful attacker gives an inbox rule: what a tidy user might call one.
EVASIVE_RULE_NAMES = ["Newsletters", "Receipts", "Archive 2026", "Vendor updates", "Low priority", "Notifications"]
BUSINESS_HOURS_UTC = range(14, 21)  # 09:00 to 16:00 in Toronto, where the synthetic office is


def evade(tenant, attack: dict[str, Any], ip_context: dict[str, dict[str, Any]], rng: random.Random,
          home_country: str = "CA") -> dict[str, Any]:
    """Rewrite an already randomized attack as an attacker who knows the detections would run it.

    Every attacker address becomes a residential proxy in the victim's own country, every user agent becomes
    the victim's own browser, inbox rules get plausible names, and the intrusion moves into business hours.
    What is left to catch is behaviour: an address the user has never used, the sequence of actions and what
    they do. Returns the new IP context entries.
    """
    malicious = {i for ids in tenant.malicious.values() for i in ids}

    def is_bad(record: dict[str, Any]) -> bool:
        return (record.get("id") or record.get("Id") or record.get("RequestId")) in malicious

    victims = {attack.get("victim")} | {v.get("user") for v in attack.get("additional_victims", [])}
    benign = [r for r in tenant.signins if not is_bad(r) and r.get("userPrincipalName") in victims and r.get("userAgent")]
    browsers = [r["userAgent"] for r in benign if "Mozilla" in r["userAgent"]]
    own_agent = max(set(browsers), key=browsers.count) if browsers else (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

    context: dict[str, dict[str, Any]] = {}
    for ip in sorted(attack.get("attacker_ips", [])) + sorted(
            {ip for v in attack.get("additional_victims", []) for ip in v.get("attacker_ips", [])}):
        context[ip] = {"asn": rng.randint(65500, 65530), "org": rng.choice(EVASIVE_ORGS), "country": home_country,
                       "hosting": False}

    agents = {r["userAgent"] for r in tenant.signins if is_bad(r) and r.get("userAgent")}
    names: dict[str, str] = {}
    first = min((_parse(r[k]) for r, k in [(r, "createdDateTime") for r in tenant.signins if is_bad(r)]), default=None)
    delta = timedelta(0)
    if first is not None and first.hour not in BUSINESS_HOURS_UTC and not attack.get("keep_time"):
        target = first.replace(hour=rng.choice(list(BUSINESS_HOURS_UTC)), minute=rng.randint(0, 59))
        if target < first:
            target += timedelta(days=1)
        delta = target - first

    for records, key in ((tenant.signins, "createdDateTime"), (tenant.audit, "activityDateTime"), (tenant.ual, "CreationTime"),
                         (tenant.graph, "TimeGenerated")):
        for index, record in enumerate(records):
            if not is_bad(record):
                continue
            record = _walk(record, lambda v: own_agent if isinstance(v, str) and v in agents else v)
            record[key] = _shift(record[key], delta)
            if record.get("ipAddress") in context:
                record["autonomousSystemNumber"] = context[record["ipAddress"]]["asn"]
                record["location"] = {"city": None, "countryOrRegion": home_country}
            if record.get("Operation") in ("New-InboxRule", "Set-InboxRule"):
                for param in record.get("Parameters", []):
                    if param.get("Name") == "Name":
                        old = param["Value"]
                        names.setdefault(old, rng.choice(EVASIVE_RULE_NAMES))
                        param["Value"] = names[old]
                        if isinstance(record.get("ObjectId"), str) and record["ObjectId"].endswith("\\" + old):
                            record["ObjectId"] = record["ObjectId"][: -len(old)] + names[old]
            records[index] = record

    def fix(value: Any) -> Any:
        if isinstance(value, str) and len(value) == 20 and value[4] == "-" and value.endswith("Z"):
            try:
                return _shift(value, delta)
            except ValueError:
                return value
        return value

    attack.update(_walk({k: v for k, v in attack.items() if k != "variant"}, fix))
    attack.setdefault("variant", {})["evasive"] = {"user_agent": own_agent, "rule_names": names,
                                                   "time_shift_minutes": int(delta.total_seconds() // 60)}
    return context
