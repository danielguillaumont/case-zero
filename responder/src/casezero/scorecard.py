"""How good is it with half the logs, and how good is it on your own incidents?

Every scoreboard so far gave Case Zero complete logs. Real cases rarely have them: free Entra ID keeps sign-ins for
seven days, mailbox-read records can be switched off, and someone always forgets an export. ``degraded`` takes each log
away in turn, grades the same incidents again and prints whatever comes out.

``own`` grades Case Zero on incidents you have already closed, from a CSV you write. It runs on your computer, and the
result holds counts only: no names, addresses or domains.
"""

from __future__ import annotations

import csv
import os
import tempfile
from concurrent.futures import ProcessPoolExecutor
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any

from casezero.ingest import IngestResult
from casezero.model import Source

CAUGHT = ("confirmed", "likely")


def _without(*sources: Source):
    return lambda r: [e for e in r.events if e.source not in sources]


def _short_signins(result: IngestResult):
    if not result.events:
        return []
    since = result.events[-1].timestamp - timedelta(days=7)
    return [e for e in result.events if e.source is not Source.ENTRA_SIGNIN or e.timestamp >= since]


CUTS: dict[str, tuple[str, Any]] = {
    "complete": ("Every log", lambda r: list(r.events)),
    "week": ("Only the last 7 days of sign-ins (free Entra ID)", _short_signins),
    "no_reads": ("No mailbox-read records", lambda r: [e for e in r.events if e.operation != "MailItemsAccessed"]),
    "no_trace": ("No message trace", _without(Source.MESSAGE_TRACE)),
    "no_directory": ("No Entra audit log", _without(Source.ENTRA_AUDIT)),
    "no_graph": ("No Microsoft Graph activity", _without(Source.GRAPH_ACTIVITY)),
    "no_signins": ("No sign-in logs", _without(Source.ENTRA_SIGNIN)),
    "no_ual": ("No Unified Audit Log", _without(Source.UNIFIED_AUDIT_LOG)),
    "only_signins": ("Sign-in logs and nothing else", lambda r: [e for e in r.events if e.source is Source.ENTRA_SIGNIN]),
}


def _one(job: tuple[str, int]) -> list[dict[str, Any]]:
    from casezero.enrich import load_overrides
    from casezero.ingest import ingest
    from casezero.synth.tenant import generate
    from casezero.triage import analyze

    scenario, seed = job
    rows = []
    with tempfile.TemporaryDirectory() as scratch:
        out = Path(scratch)
        truth = generate(scenario, seed, out, randomize=True, message_trace=True)
        whole = ingest(out / "evidence")
        known = load_overrides(out / "ground_truth.json")
        victims = {truth["victim"]} | {v["user"] for v in (truth["attack"] or {}).get("additional_victims", [])} if truth["victim"] else set()
        for cut, (_, keep) in CUTS.items():
            case = analyze(replace(whole, events=keep(whole)), overrides=known)
            verdicts = {a["user"]: a["verdict"] for a in case["accounts"]}
            rows.append({"cut": cut, "scenario": scenario, "victims": len(victims), "caught": sum(verdicts.get(v) in CAUGHT for v in victims),
                         "noticed": sum(verdicts.get(v) in (*CAUGHT, "possible") for v in victims),
                         "false": sum(v in CAUGHT for u, v in verdicts.items() if u not in victims)})
    return rows


def degraded(seeds: list[int], scenarios: tuple[str, ...] | None = None, workers: int | None = None) -> dict[str, Any]:
    from casezero.synth.tenant import SCENARIOS, V7_SCENARIOS

    chosen = scenarios or tuple(s for s in SCENARIOS if s not in V7_SCENARIOS and not s.startswith("okta"))
    jobs = [(s, n) for s in chosen for n in seeds]
    count = workers or min(8, os.cpu_count() or 1)
    if count > 1 and len(jobs) > 4:
        with ProcessPoolExecutor(count) as pool:
            rows = [r for batch in pool.map(_one, jobs, chunksize=4) for r in batch]
    else:
        rows = [r for job in jobs for r in _one(job)]
    board = []
    for cut, (label, _) in CUTS.items():
        mine = [r for r in rows if r["cut"] == cut]
        victims = sum(r["victims"] for r in mine)
        missed: dict[str, int] = {}
        for r in mine:
            if r["victims"] > r["caught"]:
                missed[r["scenario"]] = missed.get(r["scenario"], 0) + r["victims"] - r["caught"]
        board.append({"cut": cut, "logs": label, "victims": victims, "caught": sum(r["caught"] for r in mine), "noticed": sum(r["noticed"] for r in mine),
                      "false_accounts": sum(r["false"] for r in mine),
                      "detection_rate": round(sum(r["caught"] for r in mine) / victims, 4) if victims else None,
                      "missed": dict(sorted(missed.items(), key=lambda kv: -kv[1]))})
    return {"kind": "degraded", "incidents": len(jobs), "seeds": [min(seeds), max(seeds)], "scenarios": len(chosen), "board": board}


def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.1f}%"


def markdown(result: dict[str, Any]) -> str:
    lines = [f"# With half the logs: {result['incidents']:,} made-up incidents, seeds {result['seeds'][0]} to {result['seeds'][1]}", "",
             "Each row grades the same incidents with one kind of log taken away. All of them are synthetic.", "",
             "| Logs you have | Stolen accounts found | At least flagged for a look | Innocent accounts accused | Missed most |", "|---|---|---|---|---|"]
    for row in result["board"]:
        missed = ", ".join(f"{k} ({v})" for k, v in list(row["missed"].items())[:3]) or "none"
        lines.append(f"| {row['logs']} | {_pct(row['detection_rate'])} ({row['caught']:,} of {row['victims']:,}) | "
                     f"{_pct(row['noticed'] / row['victims'] if row['victims'] else None)} | {row['false_accounts']} | {missed} |")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------- your own closed incidents


def own(labels: Path, ip_db: Path | None = None) -> dict[str, Any]:
    """Grade against a CSV with the columns ``evidence`` (folder or ZIP) and ``compromised`` (addresses, ';' between)."""
    from casezero.triage import TriageInput, run

    with labels.open(encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.DictReader(handle))
    if not rows or not {"evidence", "compromised"} <= set(rows[0]):
        raise ValueError("The file needs the columns 'evidence' and 'compromised', and at least one row.")
    total = {"incidents": 0, "victims": 0, "caught": 0, "flagged": 0, "false_accounts": 0, "accounts": 0, "quiet": 0, "quiet_right": 0}
    incidents = []
    for number, row in enumerate(rows, 1):
        where = Path((row["evidence"] or "").strip()).expanduser()
        where = where if where.is_absolute() else labels.parent / where
        if not where.exists():
            raise ValueError(f"Row {number}: the evidence folder doesn't exist.")
        truth = {u.strip().lower() for u in (row["compromised"] or "").split(";") if u.strip()}
        case = run(TriageInput(evidence=where, ip_db=ip_db))
        verdicts = {(a["user"] or "").lower(): a["verdict"] for a in case["accounts"]}
        caught = sum(verdicts.get(u) in CAUGHT for u in truth)
        false = sum(v in CAUGHT for u, v in verdicts.items() if u not in truth)
        total["incidents"] += 1
        total["victims"] += len(truth)
        total["caught"] += caught
        total["flagged"] += sum(verdicts.get(u) in (*CAUGHT, "possible") for u in truth)
        total["false_accounts"] += false
        total["accounts"] += len(verdicts)
        if not truth:
            total["quiet"] += 1
            total["quiet_right"] += false == 0
        incidents.append({"row": number, "victims": len(truth), "caught": caught, "false_accounts": false})
    return {"kind": "own", **total, "detection_rate": round(total["caught"] / total["victims"], 4) if total["victims"] else None, "rows": incidents}


def own_text(result: dict[str, Any]) -> str:
    lines = [f"Your incidents: {result['incidents']}",
             f"  Stolen accounts found:        {result['caught']} of {result['victims']} ({_pct(result['detection_rate'])})",
             f"  At least flagged for a look:  {result['flagged']} of {result['victims']}",
             f"  Innocent accounts accused:    {result['false_accounts']} of {result['accounts'] - result['victims']}"]
    if result["quiet"]:
        lines.append(f"  Quiet exports left alone:     {result['quiet_right']} of {result['quiet']}")
    off = [r for r in result["rows"] if r["caught"] < r["victims"] or r["false_accounts"]]
    if off:
        lines += ["", "Worth a look (row numbers in your file):"] + [f"  row {r['row']}: found {r['caught']} of {r['victims']}, accused {r['false_accounts']} innocent" for r in off]
    return "\n".join([*lines, "", "These are counts only. They hold no names, so they are safe to share or to paste into an issue."])
