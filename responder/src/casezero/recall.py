"""Get the money back: the bank recall request, the police report and the phone script, ready in a minute.

A wire sent to a fraudster can often be frozen if the bank hears about it fast. In 2025 the FBI's recovery team froze
61% of the domestic money it was asked about (507 of 833 million dollars, IC3). People lose those hours working out
whom to call and what to say. This module writes it down for them.

Nothing is sent. Account numbers are left blank on purpose: they belong on paper or in the bank's own form, not in a
tool, a shell history or a case file.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

from casezero import __version__
from casezero.clocks import parse_time, parse_zone
from casezero.safe_text import one_line

WINDOW = timedelta(hours=72)
BLANK = "____________________"
SOURCES = (
    ("FBI IC3, Recovery Asset Team (domestic wires)", "https://www.ic3.gov/Outreach/Brochures/IC3-FFKC_Domestic.pdf"),
    ("FinCEN, Rapid Response Program (foreign accounts)", "https://www.fincen.gov/system/files/2026-04/RRPFactSheet.pdf"),
)
# country -> (who to report to, address). The bank always comes first.
REPORT_TO = {
    "us": ("FBI Internet Crime Complaint Center (IC3)", "https://www.ic3.gov"),
    "ca": ("Canadian Anti-Fraud Centre, and your local police", "https://antifraudcentre-centreantifraude.ca"),
    "uk": ("Report Fraud, the police's national service. Your bank can also be reached by dialling 159", "https://www.reportfraud.police.uk"),
    "au": ("ReportCyber, Australian Cyber Security Centre", "https://www.cyber.gov.au/report"),
    "other": ("Your national police or cybercrime unit", ""),
}


@dataclass
class Payment:
    amount: Decimal
    currency: str
    sent: datetime
    payer: str = ""
    payer_bank: str = ""
    payee: str = ""
    payee_bank: str = ""
    payee_country: str = ""
    reference: str = ""
    method: str = "wire transfer"
    offset: str = ""  # the payer's own UTC offset: the bank needs the time as the payer's statement shows it


def parse_amount(value: str) -> Decimal:
    """'48,200.00' and '48200' both work. '48.200,00' is refused: guessing wrong by a thousand would be worse."""
    text = value.strip().lstrip("$€£").strip()
    plain = text.replace(",", "") if all(len(g.split(".")[0]) == 3 for g in text.split(",")[1:]) else ""
    if not re.fullmatch(r"\d{1,12}(?:\.\d{1,2})?", plain):
        raise ValueError(f"Can't read the amount {one_line(value, 40)!r}. Write it like 48200.00.")
    amount = Decimal(plain)
    if amount <= 0:
        raise ValueError("The amount must be more than zero.")
    return amount.quantize(Decimal("0.01"))


def payment(amount: str, sent: str, currency: str = "USD", zone: str | None = None, **rest: str) -> Payment:
    code = currency.strip().upper()
    if len(code) != 3 or not code.isalpha():
        raise ValueError("The currency is a three-letter code, such as USD, CAD or EUR.")
    cleaned = {key: one_line(value or "", 160) for key, value in rest.items()}
    for key, value in cleaned.items():
        if sum(c.isdigit() for c in value) >= 7 and key in ("payer", "payer_bank", "payee", "payee_bank"):
            raise ValueError("That looks like an account number. Leave it out: write it on the printed form by hand.")
    zoned = parse_zone(zone)
    moment = parse_time(sent, zoned)
    offset = moment.astimezone(zoned).strftime("%z") if zone else ""
    return Payment(parse_amount(amount), code, moment, offset=offset, **cleaned)


def clock(p: Payment, now: datetime) -> dict[str, Any]:
    gone = now - p.sent
    if gone < timedelta(minutes=-5):
        raise ValueError("The payment time is in the future. Check the date and the time zone.")
    gone = max(gone, timedelta(0))
    left = WINDOW - gone
    hours = int(left.total_seconds() // 3600)
    if left > timedelta(0):
        text = f"{hours} hour{'s' if hours != 1 else ''} left of the first 72. Call now: every hour counts."
    else:
        text = "More than 72 hours have passed. The chance is lower, but banks still recover money later. Ask anyway, today."
    return {"hours_gone": int(gone.total_seconds() // 3600), "hours_left": max(hours, 0), "urgent": left > timedelta(0), "text": text}


def _money(p: Payment) -> str:
    return f"{p.currency} {p.amount:,.2f}"


def _cause(case: dict[str, Any] | None) -> tuple[str, list[str]]:
    """One paragraph on how the fraud happened, and the facts from the case that support it."""
    if not case:
        return ("We believe this payment was requested by a criminal posing as our supplier or colleague by email (business email compromise). "
                "We did not intend to pay the account holder."), []
    hit = [a for a in case["accounts"] if a["verdict"] in ("confirmed", "likely") and "@" in (a["user"] or "")]
    facts = []
    for a in hit[:5]:
        first, last = a.get("first_attacker_activity"), a.get("last_attacker_activity")
        facts.append(f"{one_line(a['user'], 120)}: unauthorized access from {first or 'unknown'} to {last or 'unknown'} (UTC).")
    for look in ((case.get("money") or {}).get("lookalikes") or [])[:5]:
        facts.append(f"{one_line(look['domain'], 120)} imitates {one_line(look['imitates'], 120)} and was first seen {look['first_seen']} (UTC).")
    if hit:
        cause = ("This payment was requested by a criminal using a stolen email account (business email compromise). Our mail logs show the "
                 "unauthorized access. We did not intend to pay the account holder.")
    else:
        cause = ("We believe this payment was requested by a criminal posing as our supplier or colleague by email (business email compromise). "
                 "We did not intend to pay the account holder.")
    return cause, facts


def build(p: Payment, now: datetime, country: str = "us", case: dict[str, Any] | None = None) -> dict[str, Any]:
    if country not in REPORT_TO:
        raise ValueError(f"Unknown country {country!r}; choose from {', '.join(REPORT_TO)}.")
    timer = clock(p, now)
    when = (f"{p.sent.astimezone(parse_zone(p.offset)):%Y-%m-%d %H:%M} (UTC{p.offset[:3]}:{p.offset[3:]})" if p.offset and p.offset != "+0000"
            else f"{p.sent:%Y-%m-%d %H:%M} UTC")
    cause, facts = _cause(case)
    agency, address = REPORT_TO[country]
    foreign = bool(p.payee_country) and p.payee_country.strip().lower() not in (country, {"us": "united states", "ca": "canada", "uk": "united kingdom", "au": "australia"}.get(country, ""))
    bank = p.payer_bank or "your bank"

    script = [
        f"Call {bank}'s fraud line. Use the number on your card, your statement or the bank's own website.",
        f"Say: \"I need to recall a fraudulent {p.method}. {_money(p)}, sent {when}"
        + (f", to {p.payee}" if p.payee else "") + (f" at {p.payee_bank}" if p.payee_bank else "") + ".\"",
        "Say: \"Please send a recall to the receiving bank now, mark it as fraud, and ask them to freeze the money.\"",
        "Ask: \"Do you need a hold harmless letter or letter of indemnity from us? Where do I send it?\"",
        "Write down the name of the person, the time and the case number: " + BLANK,
        f"Then report it to {agency}{': ' + address if address else ''}. Give them the bank's case number.",
    ]
    if country == "us":
        script.append("Call your nearest FBI or Secret Service field office if the amount is large"
                      + (" or the money left the country. For foreign accounts they can start FinCEN's Rapid Response Program within 72 hours." if foreign else "."))
    script.append("Phone the real supplier or colleague on a number you already had. Tell them, and agree how the real bill will be paid.")
    script.append("Don't pay anyone who offers to get the money back for a fee. That is the second scam.")

    rows = [("Amount", _money(p)), ("Sent", when), ("Payment type", p.method), ("Payment reference (wire or SWIFT number)", p.reference or BLANK),
            ("Our name on the account", p.payer or BLANK), ("Our bank", p.payer_bank or BLANK), ("Our account number", BLANK + " (fill in by hand)"),
            ("Paid to (name)", p.payee or BLANK), ("Receiving bank", p.payee_bank or BLANK), ("Receiving bank country", p.payee_country or BLANK),
            ("Receiving account or IBAN", BLANK + " (fill in by hand)"), ("Bank in between, if any", BLANK)]
    width = max(len(k) for k, _ in rows) + 2
    table = "\n".join(f"  {k + ':':<{width}}{v}" for k, v in rows)
    request = "\n".join([
        f"Subject: URGENT: fraudulent {p.method}, recall requested, {_money(p)}", "",
        f"To the fraud department, {p.payer_bank or BLANK}", "",
        "Please recall this payment now, tell the receiving bank that it is fraud, and ask them to freeze the money.", "", table, "", cause, "",
        *(["What our logs show:"] + [f"  - {f}" for f in facts] + [""] if facts else []),
        "Please confirm in writing when the recall was sent, and tell us whether you need a hold harmless letter or letter of indemnity.", "",
        f"Name:  {BLANK}", f"Phone: {BLANK}", f"Date:  {BLANK}", ""])
    complaint = "\n".join([
        f"# Facts for the police report: {agency}", "", *( [f"File it at {address}", ""] if address else []),
        "Copy these into the form. Fill in the blanks by hand.", "",
        "| What they ask | Your answer |", "|---|---|", *(f"| {k} | {v.replace('|', '/')} |" for k, v in rows),
        "| Bank told about the fraud (time, name, case number) | " + BLANK + " |", "", "## What happened", "", cause, "",
        *([*(f"- {f}" for f in facts), ""] if facts else []),
        "Keep the original emails. Don't forward them: save them as files, because forwarding removes the sender details.", ""])
    return {"kind": "recall", "clock": timer, "agency": agency, "agency_url": address, "foreign": foreign, "script": script,
            "request": request, "complaint": complaint, "sources": [{"name": n, "url": u} for n, u in SOURCES] if country == "us" else []}


def write(pack: dict[str, Any], out: Path) -> list[str]:
    out.mkdir(parents=True, exist_ok=True)
    steps = "\n".join(f"{n}. {s}" for n, s in enumerate(pack["script"], 1))
    sources = "".join(f"- {s['name']}: {s['url']}\n" for s in pack["sources"])
    files = {
        "1-call-your-bank.txt": f"{pack['clock']['text']}\n\n{steps}\n",
        "2-recall-request.txt": pack["request"],
        "3-police-report.md": pack["complaint"],
        "README.txt": f"Written by Case Zero {__version__}. Nothing has been sent. Start with 1-call-your-bank.txt.\n"
                      "This is not legal advice, and no tool can promise that the money comes back.\n" + (f"\nWhere the steps come from:\n{sources}" if sources else ""),
    }
    for name, body in files.items():
        (out / name).write_text(body, encoding="utf-8")
    return list(files)
