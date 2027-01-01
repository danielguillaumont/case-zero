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


def _raw_lines(evidence: Path, limit: int = 60) -> list[str]:
    """A slice of the actual log file, as a person would see it on opening it."""
    for path in sorted(evidence.rglob("*.json")):
        if "UnifiedAuditLog" in str(path):
            rows = json.loads(path.read_text(encoding="utf-8-sig"))
            return [json.dumps(r, separators=(",", ":"), ensure_ascii=False)[:260] for r in rows[-limit:]]
    return []


def demo() -> dict[str, Any]:
    from casezero.plain import explain
    from casezero.report import render
    from casezero.synth import generate
    from casezero.triage import TriageInput, run

    with tempfile.TemporaryDirectory() as scratch:
        out = Path(scratch)
        generate("aitm", 7, out, message_trace=True, snapshot=True)
        case = run(TriageInput(evidence=out / "evidence", ip_context=out / "ground_truth.json"))
        raw = _raw_lines(out / "evidence")
    return {"version": __version__, "events": case["scope"]["events"], "accounts": case["scope"]["users"], "verdict": case["verdict_text"],
            "plain": explain(case), "raw": raw, "report": render(case)}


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
