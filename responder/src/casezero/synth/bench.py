"""Tenant-sized benchmark: can Case Zero triage a real company's month of logs?

``build`` writes the labeled AiTM incident from the small synthetic tenant,
then streams ordinary activity for hundreds or thousands of extra staff over
30 days into extra export files beside it: interactive and token-refresh
sign-ins, Outlook sync (``MailItemsAccessed``), sent mail and SharePoint use.
``run`` times ingest and triage on the result, reports peak memory, and
checks that the verdict still lands on the victim alone, so scale is graded
on accuracy as well as speed.
"""

from __future__ import annotations

import json
import random
import sys
import time
from datetime import timedelta
from pathlib import Path
from typing import Any

from casezero.synth.tenant import (
    DOMAIN, HOME_IPS, OFFICE_IP, OUTLOOK_DESKTOP, OUTLOOK_IOS, START, USERS, WINDOWS_CHROME, Tenant, generate,
)

BENCH_DAYS = 30
HISTORY_DAYS = BENCH_DAYS - 14  # extra staff start this long before the incident tenant does
SUBJECTS = ["Patient schedule", "Re: supplies order", "Lunch Friday?", "Lab results ready", "Invoice 4471", "Shift swap"]


def build(out: Path, seats: int = 1000, seed: int = 1) -> dict[str, Any]:
    """Write ``out/evidence`` for a tenant of ``seats`` mailboxes; return its truth."""
    truth = generate("aitm", seed, out, message_trace=False)
    extra = max(0, seats - len(USERS))
    rng = random.Random(f"bench:{seats}:{seed}")
    evidence = out / "evidence"
    counts = {"entra_signin": truth["counts"]["entra_signin"], "ual": truth["counts"]["ual"]}
    with _ArrayWriter(evidence / "SignInLogs" / "SignInLogs-staff.json") as signins, \
            _ArrayWriter(evidence / "UnifiedAuditLog" / "UAL-staff.json") as ual:
        tenant = Tenant(rng=rng)
        staff = [
            (f"staff{n:05d}@{DOMAIN}", rng.choice(HOME_IPS), tenant.new_id(), rng.random() < 0.6)
            for n in range(1, extra + 1)
        ]
        first = START - timedelta(days=HISTORY_DAYS)
        for day in range(BENCH_DAYS):
            date = first + timedelta(days=day)
            weekend = date.weekday() >= 5
            for upn, home_ip, device, phone in staff:
                if weekend and rng.random() < 0.85:
                    continue
                _workday(tenant, rng, date, upn, home_ip, device, phone, light=weekend)
                signins.extend(tenant.signins)
                ual.extend(tenant.ual)
                tenant.signins.clear()
                tenant.ual.clear()
    counts["entra_signin"] += signins.count
    counts["ual"] += ual.count
    truth["bench"] = {"seats": len(USERS) + extra, "days": BENCH_DAYS, "records": counts,
                      "total_records": sum(counts.values()) + truth["counts"]["entra_audit"]}
    return truth


def _workday(tenant: Tenant, rng: random.Random, date, upn, home_ip, device, phone, light: bool) -> None:
    ip = OFFICE_IP if not light and rng.random() < 0.7 else home_ip
    start = date + timedelta(hours=13, minutes=rng.randint(0, 90))
    tenant.signin(start, upn, ip, OUTLOOK_DESKTOP, app="Microsoft Office", device_id=device)
    tenant.ual_record(start, upn, "UserLoggedIn", workload="AzureActiveDirectory", record_type=15, ip=ip,
                      ExtendedProperties=[{"Name": "UserAgent", "Value": OUTLOOK_DESKTOP}])
    hours = 2 if light else 8
    for hour in range(1, hours + 1):  # token refreshes, the bulk of a real sign-in log
        tenant.signin(start + timedelta(hours=hour, minutes=rng.randint(0, 50)), upn, ip, OUTLOOK_DESKTOP,
                      app="Office 365 Exchange Online", interactive=False, device_id=device)
    if phone:
        tenant.signin(start + timedelta(hours=rng.randint(3, 8)), upn, home_ip, OUTLOOK_IOS,
                      app="Outlook Mobile", interactive=False)
    for _ in range(rng.randint(3, 8) if light else rng.randint(30, 60)):
        tenant.ual_record(
            start + timedelta(minutes=rng.randint(1, hours * 60)), upn, "MailItemsAccessed", record_type=50, ip=ip,
            ClientInfoString="Client=MSExchangeRPC", MailboxOwnerUPN=upn, LogonType=0,
            OperationProperties=[{"Name": "MailAccessType", "Value": "Sync"}],
            Folders=[{"Path": "\\Inbox", "FolderItems": [{"InternetMessageId": f"<{tenant.new_id()}@{DOMAIN}>"}]}],
        )
    for _ in range(0 if light else rng.randint(1, 6)):
        tenant.ual_record(start + timedelta(minutes=rng.randint(1, 480)), upn, "Send", ip=ip,
                          ClientInfoString="Client=MSExchangeRPC", MailboxOwnerUPN=upn, LogonType=0,
                          Item={"Subject": rng.choice(SUBJECTS)})
    for _ in range(0 if light else rng.randint(0, 4)):
        tenant.ual_record(start + timedelta(minutes=rng.randint(1, 480)), upn, "FileAccessed", workload="SharePoint",
                          record_type=6, ip=ip, UserAgent=WINDOWS_CHROME,
                          SiteUrl="https://northwind.sharepoint.example/sites/clinic/", SourceFileName="schedule.xlsx")


class _ArrayWriter:
    """Write a JSON array one record at a time, the way large exports arrive."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.count = 0

    def __enter__(self) -> _ArrayWriter:
        self.handle = self.path.open("w", encoding="utf-8")
        self.handle.write("[")
        return self

    def extend(self, records: list[dict[str, Any]]) -> None:
        for record in records:
            self.handle.write(",\n" if self.count else "\n")
            self.handle.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")))
            self.count += 1

    def __exit__(self, *exc: object) -> None:
        self.handle.write("\n]\n")
        self.handle.close()


def peak_rss_mb() -> float | None:
    """Peak resident memory of this process in MB, where the OS reports it."""
    try:
        import resource
    except ImportError:  # Windows
        return None
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return peak / (1024 * 1024) if sys.platform == "darwin" else peak / 1024


def run(out: Path, seats: int = 1000, seed: int = 1) -> dict[str, Any]:
    """Build the tenant, then time ingest and triage and grade the verdict."""
    from casezero.ingest import ingest
    from casezero.triage import analyze
    from casezero.enrich import load_overrides

    began = time.perf_counter()
    truth = build(out, seats, seed)
    built = time.perf_counter()
    ingested = ingest(out / "evidence")
    loaded = time.perf_counter()
    case = analyze(ingested, overrides=load_overrides(out / "ground_truth.json"))
    done = time.perf_counter()
    flagged = sorted(a["user"] for a in case["accounts"] if a["verdict"] in {"confirmed", "likely"})
    events = case["scope"]["events"]
    triage_seconds = done - built
    return {
        "seats": truth["bench"]["seats"],
        "days": truth["bench"]["days"],
        "records": truth["bench"]["total_records"],
        "events": events,
        "evidence_mb": round(sum(f.stat().st_size for f in (out / "evidence").rglob("*") if f.is_file()) / 1024**2, 1),
        "generate_seconds": round(built - began, 1),
        "ingest_seconds": round(loaded - built, 1),
        "analyze_seconds": round(done - loaded, 1),
        "triage_seconds": round(triage_seconds, 1),
        "events_per_second": round(events / triage_seconds) if triage_seconds else None,
        "peak_rss_mb": round(peak_rss_mb() or 0) or None,
        "victim": truth["victim"],
        "flagged": flagged,
        "correct": flagged == [truth["victim"]],
    }
