"""Decisions that stick: mark a finding as expected, with a reason, and keep the record.

``case-zero decide <report folder> --finding N --reason "..." --by "Dana"``
turns the analyst's call into the narrowest allowlist rule that covers it:

* a finding with source IPs becomes a network rule for exactly those
  addresses (/32 or /128), that account and that check;
* a finding about an app becomes an automation rule for that app id, that
  account and that check;
* anything else becomes a rule for that account and that check only.

The decision is appended to ``decisions.json`` (who, when, why, which finding,
which rule) and every decision is rendered into ``decisions.allow.toml``,
which the re-triage loads, together with any allowlist you already use. The
suppressed finding stays in the report under "Suppressed", with the reason and
who decided. A high-severity finding from after the attacker got in (a rule,
forwarding, a sent fraud email) is never suppressed without ``force``.
"""

from __future__ import annotations

import ipaddress
import json
import re
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

from casezero.triage import POST_PHASES

_GUID = re.compile(r"^[0-9a-fA-F-]{8,64}$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
DECISIONS = "decisions.json"
RULES = "decisions.allow.toml"


class DecisionError(ValueError):
    pass


def candidates(case: dict[str, Any]) -> list[dict[str, Any]]:
    """The findings a person can decide on: medium and high, in report order."""
    return [f for f in case["findings"] if f["severity"] in ("high", "medium")]


def _quote(value: str) -> str:
    # A JSON string is a valid TOML basic string: quotes, backslashes and control characters are escaped.
    return json.dumps(_CONTROL.sub(" ", value)[:300], ensure_ascii=False)


def _list(values: list[str]) -> str:
    return "[" + ", ".join(_quote(v) for v in values) + "]"


def rule_for(case: dict[str, Any], finding: dict[str, Any], reason: str, by: str, when: str,
             expires: date | None, forced: bool = False) -> tuple[str, dict[str, Any]]:
    """The TOML text of the narrowest rule that covers this finding, and a plain description."""
    user = finding.get("user")
    if not user or str(user).startswith(("host:", "app:")):
        raise DecisionError("Only findings about an account can be decided here.")
    ips = sorted(set(finding.get("ips") or []))
    if not ips:
        ips = sorted({r["ip"] for i in finding["evidence"] if (r := case["evidence"].get(i)) and r.get("ip")})
    app_id = str(finding["facts"].get("app_id") or "")
    label = (("FORCED over a high-severity finding: " if forced else "") + f"{reason} (decided by {by}, {when[:10]})")
    lines = []
    if ips:
        nets = []
        for ip in ips:
            try:
                address = ipaddress.ip_address(ip)
            except ValueError:
                raise DecisionError(f"{ip!r} is not an IP address.") from None
            nets.append(f"{address}/{address.max_prefixlen}")
        lines += ["[[network]]", f"cidrs = {_list(nets)}"]
        scope = {"kind": "network", "cidrs": nets}
    elif app_id and _GUID.match(app_id):
        lines += ["[[automation]]", f"app_ids = {_list([app_id])}"]
        scope = {"kind": "automation", "app_ids": [app_id]}
    else:
        lines += ["[[automation]]"]
        scope = {"kind": "automation"}
    lines += [f"reason = {_quote(label)}", f"users = {_list([user])}", f"detections = {_list([finding['detection']])}"]
    if expires:
        lines.append(f"expires = {expires.isoformat()}")
    return "\n".join(lines) + "\n", {**scope, "users": [user], "detections": [finding["detection"]],
                                      "expires": expires.isoformat() if expires else None}


def decide(folder: Path, number: int, reason: str, by: str, expires: date | None = None, force: bool = False,
           now: datetime | None = None) -> dict[str, Any]:
    case = json.loads((folder / "case.json").read_text(encoding="utf-8"))
    found = candidates(case)
    if not 1 <= number <= len(found):
        raise DecisionError(f"There is no finding {number}. Use --list to see the {len(found)} you can decide on.")
    finding = found[number - 1]
    if not reason.strip() or not by.strip():
        raise DecisionError("A decision needs a reason and the name of the person making it.")
    if finding["severity"] == "high" and finding["phase"] in POST_PHASES and not force:
        raise DecisionError(f"'{finding['title']}' is a high-severity action taken inside the account. Marking it "
                            "expected hides it from the verdict, so it needs --force, and the report will say so.")
    when = (now or datetime.now(timezone.utc)).isoformat(timespec="seconds").replace("+00:00", "Z")
    toml, scope = rule_for(case, finding, reason.strip(), by.strip()[:80], when, expires, force)
    record = {"decided": when, "by": by.strip()[:80], "reason": reason.strip()[:300], "forced": bool(force),
              "finding": {k: finding[k] for k in ("detection", "title", "severity", "user", "timestamp", "summary")},
              "rule": scope, "rule_toml": toml, "case_sha256": case.get("case_sha256")}
    path = folder / DECISIONS
    existing = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else []
    existing.append(record)
    path.write_text(json.dumps(existing, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    write_rules(folder)
    return record


def write_rules(folder: Path) -> Path:
    records = json.loads((folder / DECISIONS).read_text(encoding="utf-8")) if (folder / DECISIONS).is_file() else []
    text = "# Written by case-zero decide from decisions.json. Edit the decisions, not this file.\n\n"
    text += "\n".join(r["rule_toml"] for r in records)
    target = folder / RULES
    target.write_text(text, encoding="utf-8")
    return target


def combined_allowlist(folder: Path, extra: Path | None) -> Path | None:
    """One allowlist file: the analyst's own (if any) followed by the decisions. Arrays of tables concatenate."""
    rules = folder / RULES
    if not rules.is_file():
        return extra
    if not extra:
        return rules
    merged = folder / "allowlist.merged.toml"
    merged.write_text(extra.read_text(encoding="utf-8") + "\n\n" + rules.read_text(encoding="utf-8"), encoding="utf-8")
    return merged
