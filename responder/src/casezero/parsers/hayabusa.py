"""Windows endpoint detections from Hayabusa JSON/JSONL timelines.

Hayabusa (Yamato Security) runs thousands of Sigma rules over EVTX files from
a KAPE or Velociraptor collection. Case Zero does not re-run those rules: it
reads the timeline Hayabusa writes (``hayabusa json-timeline -L``), keeps the
provenance, and folds the alerts into the same per-account story, verdict and
report as the Microsoft 365 logs.
"""

from __future__ import annotations

import re
from typing import Any

from casezero.model import Event, Provenance, Source, clean_ip, clean_str, clean_user, parse_timestamp
from casezero.parsers._util import bounded

SOURCE = Source.ENDPOINT

LEVELS = {
    "crit": "critical", "critical": "critical", "high": "high", "med": "medium", "medium": "medium",
    "low": "low", "info": "informational", "informational": "informational",
}
TACTICS = {
    "recon": "reconnaissance", "resdev": "resource_development", "initaccess": "initial_access",
    "exec": "execution", "persis": "persistence", "privesc": "privilege_escalation", "evas": "defense_evasion",
    "credaccess": "credential_access", "disc": "discovery", "latmov": "lateral_movement", "collect": "collection",
    "c2": "command_and_control", "exfil": "exfiltration", "impact": "impact",
}
_OFFSET_SPACE = re.compile(r"\s+([+-]\d{2}:?\d{2})$")


def matches(record: dict[str, Any]) -> bool:
    return "RuleTitle" in record and "Level" in record and "Timestamp" in record and "Computer" in record


def _tactics(record: dict[str, Any]) -> list[str]:
    raw = record.get("MitreTactics") or []
    if isinstance(raw, str):
        raw = [part.strip() for part in raw.split("¦") if part.strip()]
    result = []
    for item in raw if isinstance(raw, list) else []:
        key = re.sub(r"[^a-z0-9]", "", str(item).lower())
        result.append(TACTICS.get(key, key))
    return result


def parse(record: dict[str, Any], provenance: Provenance) -> Event | str:
    stamp = record.get("Timestamp")
    if isinstance(stamp, str):
        stamp = _OFFSET_SPACE.sub(r"\1", stamp.strip())
    timestamp = parse_timestamp(stamp)
    if timestamp is None:
        return "no parseable Timestamp"
    title = clean_str(record.get("RuleTitle"), 256)
    computer = clean_str(record.get("Computer"), 256)
    if not title or not computer:
        return "no RuleTitle or Computer"
    level = LEVELS.get(str(record.get("Level", "")).lower(), "informational")

    details = record.get("Details") if isinstance(record.get("Details"), dict) else {}
    extra = record.get("ExtraFieldInfo") if isinstance(record.get("ExtraFieldInfo"), dict) else {}
    fields = {**extra, **details}
    user = next((fields[k] for k in ("TgtUser", "User", "SrcUser", "SubjectUserName", "TargetUserName") if fields.get(k) not in (None, "", "-", "n/a")), None)
    ip = next((fields[k] for k in ("SrcIP", "IpAddress", "SourceAddress") if fields.get(k) not in (None, "", "-", "::1", "127.0.0.1")), None)

    return Event(
        timestamp=timestamp,
        source=SOURCE,
        operation=title,
        user=clean_user(user),
        ip=clean_ip(ip),
        user_agent=None,
        application=clean_str(record.get("Channel"), 128),
        success=None,
        country=None,
        provenance=Provenance(
            file=provenance.file,
            locator=provenance.locator,
            record_sha256=provenance.record_sha256,
            record_id=clean_str(record.get("RecordID"), 64),
        ),
        details={
            "host": computer.lower(),
            "level": level,
            "event_id": record.get("EventID"),
            "channel": clean_str(record.get("Channel"), 128),
            "tactics": _tactics(record),
            "rule_file": clean_str(record.get("RuleFile"), 256),
            "evtx_file": clean_str(record.get("EvtxFile"), 512),
            "fields": bounded(fields),
        },
    )
