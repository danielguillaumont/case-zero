"""Spot the hacker: a one-minute case, new every day.

Each case is real output of the synthetic tenant generator: one person's ordinary week with an attacker's steps mixed
in, told in plain sentences. You tick what the attacker did, and see how each step gives itself away. The same date
gives everyone the same case, so a team can compare. ``answer_key`` is checked against Case Zero's own triage in the
tests, so the game never teaches something the product wouldn't flag.
"""

from __future__ import annotations

import random
import tempfile
from datetime import date, timedelta
from pathlib import Path
from typing import Any

from casezero.model import Event, Source

EPOCH = date(2027, 1, 1)
LOCAL = timedelta(hours=-5)  # the practice is in Toronto; the whole synthetic window falls in standard time
SCENARIOS = ("aitm", "session_theft", "mfa_fatigue", "payroll_diversion", "device_code")
ROWS, BAD = 8, 3
CASES = 120  # then they repeat
COUNTRY = {"CA": "Canada", "US": "the United States", "NL": "the Netherlands", "BR": "Brazil", "NG": "Nigeria", "RO": "Romania", "DE": "Germany",
           "GB": "the United Kingdom", "FR": "France", "RU": "Russia", "SG": "Singapore", "VN": "Vietnam", "BG": "Bulgaria", "IN": "India", "UA": "Ukraine", "PL": "Poland", "SE": "Sweden", "HK": "Hong Kong", "TR": "Turkey", "LT": "Lithuania",
           "MD": "Moldova", "ID": "Indonesia", "ZA": "South Africa", "KR": "South Korea", "JP": "Japan", "CH": "Switzerland", "FI": "Finland"}
LESSON = {
    "aitm": "A fake sign-in page passed the password and the phone approval straight to the attacker. A sign-in from a country the person is not in is the first clue.",
    "session_theft": "Nobody typed a password. The attacker copied the browser's signed-in session, so there was no phone prompt to refuse.",
    "mfa_fatigue": "The attacker kept sending phone prompts until one was approved. If you get a prompt you didn't ask for, say no and call IT.",
    "payroll_diversion": "The goal was one pay cheque. A change of bank details deserves a phone call, even when the email comes from the right address.",
    "device_code": "The person typed a code on Microsoft's real page. The code belonged to the attacker. Never enter a code that someone sent you.",
}


def _device(agent: str | None) -> str:
    text = agent or ""
    for words, name in (("Outlook-iOS", "their phone"), ("iPhone", "their phone"), ("axios", "an automated tool"), ("python", "an automated tool"), ("Linux", "a Linux computer"),
                        ("Macintosh", "a Mac"), ("Windows", "a Windows computer")):
        if words in text:
            return name
    return "a browser"


def _sentence(event: Event) -> tuple[str, str] | None:
    """(kind, sentence) for an event a person would understand, or None to leave it out."""
    d, op = event.details, event.operation
    if event.source is Source.ENTRA_SIGNIN:
        place = f"{d['city']}, {COUNTRY.get(event.country, event.country)}" if d.get("city") and event.country else COUNTRY.get(event.country or "", event.country or "an unknown place")
        if event.success is False:
            return ("denied", f"Sign-in from {place} stopped: the phone prompt was not approved") if d.get("error_code") in (50074, 500121, 50076) else None
        return "signin", f"Signed in from {place} using {_device(event.user_agent)}"
    if op == "New-InboxRule":
        p = d.get("parameters") or {}
        words = (p.get("SubjectOrBodyContainsWords") or "").replace(";", ", ")
        what = f"mail with the words {words}" if words else f"mail from {(p.get('From') or p.get('FromAddressContainsWords') or '').replace(';', ' or ') or 'one sender'}"
        return "rule", f"Made a mail rule named “{p.get('Name')}”: move {what} to {p.get('MoveToFolder') or 'Deleted Items'}"
    if op == "Set-Mailbox" and (d.get("parameters") or {}).get("ForwardingSmtpAddress"):
        return "forward", f"Set all mail to be copied to {d['parameters']['ForwardingSmtpAddress'].removeprefix('smtp:')}"
    if op == "Send" and (d.get("item") or {}).get("Subject"):
        return "send", f"Sent an email: “{d['item']['Subject']}”"
    if op in ("FileAccessed", "FileDownloaded") and d.get("sourceFileName"):
        return "file", f"{'Downloaded' if op == 'FileDownloaded' else 'Opened'} the file {d['sourceFileName']}"
    if op == "AnonymousLinkCreated":
        return "link", f"Made a public link to the file {d.get('sourceFileName')}"
    if op in ("HardDelete", "SoftDelete") and d.get("affectedItems"):
        return "delete", f"Deleted the email “{d['affectedItems'][0].get('Subject')}”"
    if op == "MailItemsAccessed" and "REST" in (d.get("client_info") or ""):
        return "read", "Read a batch of emails through an automated connection"
    if op == "CopilotInteraction":
        return "ai", "Asked Copilot to look through their mail and files"
    if event.source is Source.ENTRA_AUDIT and op == "User registered security info":
        return "mfa", "Added a new phone app for approving sign-ins"
    return None


WHY = {
    "signin": "{first} works in Toronto. This sign-in came from somewhere else, on a device {first} doesn't use.",
    "denied": "{first} didn't ask for this prompt. Someone else had the password and was trying it.",
    "rule": "Nobody hides their own invoices. The rule keeps {first} from seeing the replies.",
    "forward": "Every email now also goes to a stranger.",
    "send": "This is the fraud itself, sent from the real mailbox so that people trust it.",
    "file": "It was taken in the same session as the strange sign-in.",
    "read": "{first} reads mail in Outlook. This was a program copying it.",
    "link": "Anyone with the link can open the file, with no account.",
    "delete": "They removed the message that would have given them away.",
    "ai": "The attacker used {first}'s own assistant to find what was worth stealing.",
    "mfa": "With their own approval app added, they can sign in again after a password change.",
}
FINE = {
    "signin": "{first}'s usual place and device.", "send": "An ordinary email, sent from the usual computer.", "file": "A file {first} uses for work.",
    "rule": "A named rule that files newsletters. Normal.", "mfa": "Done from the office, in working hours, on {first}'s own computer.",
}


def _when(event: Event) -> str:
    local = event.timestamp + LOCAL
    hour = local.hour % 12 or 12
    return f"{local:%a} {local.day} {local:%b}, {hour}:{local:%M} {'am' if local.hour < 12 else 'pm'}"


def puzzle(seed: int) -> dict[str, Any]:
    """One case. The same seed always gives the same one."""
    from casezero.ingest import ingest
    from casezero.synth.tenant import generate

    scenario = SCENARIOS[seed % len(SCENARIOS)]
    rng = random.Random(f"spot:{seed}")
    for source in range(5000 + seed, 50000, 1000):
        with tempfile.TemporaryDirectory() as scratch:
            truth = generate(scenario, source, Path(scratch), randomize=True)
            events = ingest(Path(scratch) / "evidence").events
        guilty = {i for ids in truth["malicious_record_ids"].values() for i in ids}
        origin = {e.country for e in events if e.source is Source.ENTRA_SIGNIN and e.provenance.record_id in guilty}
        # An attacker in the person's own country needs more than a sentence to explain, and Nigeria is a tired cliche.
        if not origin & {"CA", "NG"} and origin <= set(COUNTRY):
            break
    victim = truth["victim"]
    first = victim.split(".")[0].capitalize()
    good: dict[str, list[tuple[Event, str, str]]] = {}
    bad: dict[str, list[tuple[Event, str, str]]] = {}
    for event in events:
        if event.user != victim:
            continue
        told = _sentence(event)
        if not told:
            continue
        side = bad if event.provenance.record_id in guilty else good
        if told[0] not in (WHY if side is bad else FINE):
            continue
        side.setdefault(told[0], []).append((event, *told))
    # The sign-in explains the rest, so it is always one of the clues; the others vary.
    kinds = [k for k in bad if k != "signin"]
    rng.shuffle(kinds)
    kinds.sort(key=lambda k: k not in ("rule", "forward", "send"))
    chosen = [bad[k][0] for k in (["signin"] if "signin" in bad else []) + kinds][:BAD]
    # Only the days around the break-in, before and after it, so that "the last three" isn't the answer.
    start = min(e.timestamp for e, _, _ in chosen)
    pool = [item for items in good.values() for item in items if abs(item[0].timestamp - start) <= timedelta(days=4)]
    rng.shuffle(pool)
    picked: list[tuple[Event, str, str]] = []
    for kind in ("signin", "mfa", "rule"):  # one honest look-alike of each, so that the kind of event alone isn't the answer
        item = next((p for p in pool if p[1] == kind), None)
        if item:
            picked.append(item)
    later = [p for p in pool if p[0].timestamp > start]
    said = {p[2] for p in picked}
    for item in [*later[:3], *pool]:
        if item not in picked and item[2] not in said:
            picked.append(item)
            said.add(item[2])
    rows = sorted([*((e, k, t, True) for e, k, t in chosen), *((e, k, t, False) for e, k, t in picked[: ROWS - len(chosen)])], key=lambda r: r[0].timestamp)
    return {"seed": seed, "who": victim.split("@")[0].replace(".", " ").title(), "first": first,
            "job": "works at a dental office in Toronto, Monday to Friday, on a Windows computer and a phone",
            "rows": [{"when": _when(e), "what": t, "bad": b, "why": (WHY if b else FINE)[k].replace("{first}", first), "event": e.event_id} for e, k, t, b in rows],
            "bad": len(chosen), "lesson": LESSON[scenario], "scenario": scenario, "source": source}


def number_for(day: date, size: int) -> int:
    return (day - EPOCH).days % size


def score(case: dict[str, Any], picked: set[int]) -> dict[str, Any]:
    """``picked`` are row numbers from 1. A wrong accusation costs as much as a miss."""
    guilty = {n for n, r in enumerate(case["rows"], 1) if r["bad"]}
    found, wrong = len(picked & guilty), len(picked - guilty)
    return {"found": found, "of": len(guilty), "wrong": wrong, "perfect": found == len(guilty) and not wrong}


def play(case: dict[str, Any], ask=input, say=print) -> dict[str, Any]:
    say(f"{case['who']} {case['job']}.\nSomeone else was in this account. Which {case['bad']} of these were not {case['first']}?\n")
    for n, row in enumerate(case["rows"], 1):
        say(f"  {n}. {row['when']:<20} {row['what']}")
    answer = ask(f"\nType {case['bad']} numbers: ")
    picked = {int(x) for x in answer.replace(",", " ").split() if x.isascii() and x.isdigit() and 1 <= int(x) <= len(case["rows"])}
    result = score(case, picked)
    say(f"\nYou found {result['found']} of {result['of']}" + (f" and accused {result['wrong']} innocent one{'s' if result['wrong'] != 1 else ''}." if result["wrong"] else "."))
    for n, row in enumerate(case["rows"], 1):
        if row["bad"] or n in picked:
            say(f"  {'HACKER' if row['bad'] else 'fine  '} {n}. {row['what']}\n         {row['why']}")
    say(f"\n{case['lesson']}")
    return result
