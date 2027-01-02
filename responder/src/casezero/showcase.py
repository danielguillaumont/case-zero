"""What the website shows before it loads anything heavy, made by the real engine when the site is built.

Nothing on the landing page is mocked up: the sample case, the email answers and the daily cases all come from here.
"""

from __future__ import annotations

import json
import random
import tempfile
from email import message_from_bytes, policy
from pathlib import Path
from typing import Any

from casezero import __version__

SAMPLES = (("supplier_bank_change", "A supplier's new bank account"), ("boss_gift_cards", "A favor for the boss"),
           ("fake_microsoft", "Your password expires today"), ("hacked_supplier", "A real supplier, really hacked"), ("real_invoice", "An ordinary invoice"))


# One plain verb for each kind of record, for the chart at the top of the page.
VERBS = {"SignIn": "signed in", "UserLoggedIn": "signed in", "MailItemsAccessed": "opened mail", "Send": "sent an email",
         "FileAccessed": "opened a file", "MessageTrace": "email delivered", "New-InboxRule": "made a mail rule",
         "MailboxState": "mailbox settings saved", "InboxRuleState": "mailbox settings saved"}


def _raw_lines(evidence: Path, attacker_ips: set[str], before: int = 14, limit: int = 60) -> list[dict[str, Any]]:
    """A slice of the actual log file around the break-in, as a person would see it on opening it."""
    for path in sorted(evidence.rglob("*.json")):
        if "UnifiedAuditLog" in str(path):
            rows = [json.dumps(r, separators=(",", ":"), ensure_ascii=False) for r in json.loads(path.read_text(encoding="utf-8-sig"))]
            bad = [any(f'"{ip}"' in row or f'\\"{ip}\\"' in row for ip in attacker_ips) for row in rows]
            start = max(0, bad.index(True) - before) if True in bad else 0
            return [{"text": row[:260], "bad": hit} for row, hit in list(zip(rows, bad))[start:start + limit]]
    return []


def _field(case: dict[str, Any], evidence: Path) -> dict[str, Any]:
    """Every record in the case as [minute, person, verb, intruder], so the page can draw all of them."""
    from casezero.ingest import ingest

    events = sorted(ingest(evidence).events, key=lambda ev: ev.timestamp)
    domains = tuple("@" + d for d in case["scope"]["tenant_domains"])
    attacker_ips = {ip for a in case["accounts"] for ip in a["attacker_ips"]}
    start = events[0].timestamp.replace(hour=0, minute=0, second=0, microsecond=0)

    def owner(event: Any) -> str:
        people = [event.user or "", *(r["address"] for r in event.details.get("recipients") or [])]
        return next((p for p in people if p.endswith(domains)), "")

    people = sorted({owner(ev) for ev in events} - {""})
    verbs = sorted(set(VERBS.values()) | {"changed a setting"})
    marks = [[round((ev.timestamp - start).total_seconds() / 60, 1), people.index(owner(ev)), verbs.index(VERBS.get(ev.operation, "changed a setting")),
              int(ev.ip in attacker_ips)] for ev in events if owner(ev)]
    return {"start": start.isoformat().replace("+00:00", "Z"), "verbs": verbs, "marks": marks,
            "people": [p.split("@")[0].replace(".", " ").title() for p in people]}


def demo() -> dict[str, Any]:
    from casezero.plain import explain
    from casezero.report import render
    from casezero.synth import generate
    from casezero.triage import TriageInput, run

    with tempfile.TemporaryDirectory() as scratch:
        out = Path(scratch)
        generate("aitm", 7, out, message_trace=True, snapshot=True)
        case = run(TriageInput(evidence=out / "evidence", ip_context=out / "ground_truth.json"))
        raw = _raw_lines(out / "evidence", {ip for a in case["accounts"] for ip in a["attacker_ips"]})
        field = _field(case, out / "evidence")
    return {"version": __version__, "events": case["scope"]["events"], "accounts": case["scope"]["users"], "verdict": case["verdict_text"],
            "plain": explain(case), "raw": raw, "field": field, "report": render(case)}


def emails() -> list[dict[str, Any]]:
    from casezero.mailcheck import check
    from casezero.synth.emails import frauds, ordinary

    rng = random.Random("showcase")
    every = {**frauds(rng), **ordinary(rng)}
    shown = []
    for name, label in SAMPLES:
        message = message_from_bytes(every[name], policy=policy.default)
        body = message.get_body(("plain",))
        shown.append({"label": label, "from": str(message["From"]), "subject": str(message["Subject"]), "body": body.get_content().strip() if body else "",
                      "attachments": [p.get_filename() for p in message.iter_attachments()], "result": check(every[name])})
    return shown


def cases(first: int = 0, last: int | None = None) -> list[dict[str, Any]]:
    from casezero.spot import CASES, puzzle

    keep = ("who", "first", "job", "rows", "bad", "lesson")
    made = []
    for seed in range(first, CASES if last is None else last):
        case = {k: v for k, v in puzzle(seed).items() if k in keep}
        case["rows"] = [{k: r[k] for k in ("when", "what", "bad", "why")} for r in case["rows"]]
        made.append(case)
    return made
