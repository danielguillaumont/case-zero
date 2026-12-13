"""Follow the money: lookalike domains and the counterparties to call.

BEC is payment fraud. Two things decide whether money can still be recalled:
how fast the bank is asked, and whether every counterparty in a touched
payment conversation is warned through a channel the attacker doesn't
control. This module reads the message trace for:

* **Lookalike domains.** A sender or recipient domain that imitates the
  tenant's own domain or a regular correspondent's (one character changed,
  swapped or added, a homoglyph such as ``rn`` for ``m`` or ``1`` for ``l``,
  an IDN with confusable letters, a different top-level domain, or the real
  name with a word bolted on), first seen in the evidence window.
* **Money at risk.** Every external party in payment-themed mail that the
  attacker sent from a compromised mailbox, or that a lookalike domain
  exchanged with staff, with first and last contact and what to do.

Nothing here contacts anyone. It produces the list a person calls from.
"""

from __future__ import annotations

import re
import unicodedata
from collections import defaultdict
from datetime import datetime
from typing import Any

from casezero.model import Event, Source

PAYMENT = re.compile(
    r"\b(invoice|inv\s*#|payment|remit|remittance|wire|ach|bank|banking|account details|iban|swift|routing|"
    r"overdue|past due|statement|transfer|direct deposit|payroll|w-?2|vendor|purchase order|po\s*#|refund)\b", re.I)
SEPARATORS = re.compile(r"[-_.]")
BOLT_ON = {"billing", "invoice", "invoices", "pay", "payment", "payments", "secure", "mail", "email", "accounts",
           "account", "finance", "remit", "ap", "ar", "online", "portal", "support", "team", "group", "inc", "llc",
           "corp", "co", "us", "usa", "uk", "ca", "global", "services", "service", "docs", "verify"}
HOMOGLYPHS = (("rn", "m"), ("vv", "w"), ("cl", "d"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"), ("i", "l"))
CONFUSABLES = str.maketrans({"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i",
                             "ј": "j", "ѕ": "s", "ԁ": "d", "ɡ": "g", "ⅼ": "l", "ı": "i"})
MIN_LABEL = 5  # shorter names collide by chance


def _domain(address: str | None) -> str | None:
    if not address or "@" not in address:
        return None
    return address.rsplit("@", 1)[1].strip(" >\"'").lower() or None


def _split(domain: str) -> tuple[str, str]:
    """Registrable label and suffix, good enough for comparison: 'mail.acme.co.uk' -> ('acme', 'co.uk')."""
    parts = domain.split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in ("co", "com", "org", "net", "ac", "gov"):
        return parts[-3], ".".join(parts[-2:])
    if len(parts) >= 2:
        return parts[-2], parts[-1]
    return domain, ""


def _unicode(label: str) -> str:
    if label.startswith("xn--"):
        try:
            label = label.encode("ascii").decode("idna")
        except UnicodeError:
            return label
    return unicodedata.normalize("NFKC", label).translate(CONFUSABLES)


def _skeleton(label: str) -> str:
    text = _unicode(label)
    for wrong, right in HOMOGLYPHS:
        text = text.replace(wrong, right)
    return text


def _distance(a: str, b: str) -> int:
    """Optimal string alignment distance (edits, with adjacent swaps counted as one)."""
    if abs(len(a) - len(b)) > 2:
        return 3
    previous2: list[int] = []
    previous = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        current = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            current[j] = min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                current[j] = min(current[j], previous2[j - 2] + 1)
        previous2, previous = previous, current
    return previous[-1]


def imitates(candidate: str, original: str) -> str | None:
    """Why ``candidate`` looks like ``original``, or None. Identical domains never match."""
    if candidate == original:
        return None
    label, suffix = _split(candidate)
    real, real_suffix = _split(original)
    if len(real) < MIN_LABEL:
        return None
    if label == real:
        return f"same name with a different ending ({suffix} for {real_suffix})" if suffix != real_suffix else None
    if _unicode(label) == real and label != real:
        return "look-alike characters in an international domain name"
    if _skeleton(label) == _skeleton(real):
        return "look-alike characters (such as rn for m, or 1 for l)"
    words = [w for w in SEPARATORS.split(label) if w]
    real_words = [w for w in SEPARATORS.split(real) if w]
    extra = [w for w in words if w not in real_words]
    if (real in label or all(w in words for w in real_words)) and extra and all(w in BOLT_ON for w in extra):
        return f"the real name with '{'-'.join(extra)}' added"
    if label.replace("-", "") == real.replace("-", ""):
        return "the real name with hyphens moved"
    distance = _distance(label, real)
    if distance == 1 or (distance == 2 and len(real) >= 9):
        return f"{distance} character{'s' if distance > 1 else ''} away from the real name"
    return None


def _messages(events: list[Event]) -> list[dict[str, Any]]:
    """One entry per traced message: sender, recipients, subject, time and the trace events behind it."""
    grouped: dict[tuple, dict[str, Any]] = {}
    for event in events:
        if event.source is not Source.MESSAGE_TRACE:
            continue
        key = (event.user, event.details.get("message_id") or event.event_id)
        message = grouped.setdefault(key, {"sender": event.user, "subject": event.details.get("subject") or "",
                                           "time": event.timestamp, "recipients": set(), "events": []})
        message["time"] = min(message["time"], event.timestamp)
        message["events"].append(event.event_id)
        message["recipients"].update(r["address"] for r in event.details.get("recipients", []) if r.get("address"))
    return sorted(grouped.values(), key=lambda m: (m["time"], m["sender"] or ""))


def correspondents(messages: list[dict[str, Any]], tenant_domains: set[str]) -> dict[str, set]:
    """External domains staff exchange mail with on at least two different days: the partners worth protecting."""
    days: dict[str, set] = defaultdict(set)
    for message in messages:
        sender_domain = _domain(message["sender"])
        internal_sender = sender_domain in tenant_domains
        for recipient in message["recipients"]:
            domain = _domain(recipient)
            if internal_sender and domain and domain not in tenant_domains:
                days[domain].add(message["time"].date())
            if not internal_sender and sender_domain and domain in tenant_domains:
                days[sender_domain].add(message["time"].date())
    return {domain: seen for domain, seen in days.items() if len(seen) >= 2}


def _iso(moment: datetime) -> str:
    return moment.isoformat().replace("+00:00", "Z")


def lookalikes(events: list[Event], tenant_domains: set[str]) -> list[dict[str, Any]]:
    messages = _messages(events)
    partners = correspondents(messages, tenant_domains)
    protected = {d: "your own domain" for d in tenant_domains}
    # Oldest first: a lookalike that kept writing for two days must not become a "regular correspondent" itself.
    for domain in sorted(partners, key=lambda d: (min(partners[d]), d)):
        if not any(imitates(domain, original) for original in protected):
            protected[domain] = "a regular correspondent"
    found: dict[str, dict[str, Any]] = {}
    for message in messages:
        sender_domain = _domain(message["sender"])
        parties = [(message["sender"], "sent", sender_domain)] + [(r, "received", _domain(r)) for r in message["recipients"]]
        for address, role, domain in parties:
            if not domain or domain in protected:
                continue
            for original, kind in protected.items():
                reason = imitates(domain, original)
                if not reason:
                    continue
                entry = found.setdefault(domain, {
                    "domain": domain, "imitates": original, "imitated_party": kind, "reason": reason,
                    "first_seen": _iso(message["time"]), "last_seen": _iso(message["time"]), "inbound": 0, "outbound": 0,
                    "addresses": set(), "staff": set(), "subjects": [], "payment_themed": False, "evidence": [],
                })
                entry["last_seen"] = _iso(message["time"])
                entry["addresses"].add(address)
                if role == "sent":
                    entry["inbound"] += 1
                    entry["staff"].update(r for r in message["recipients"] if _domain(r) in tenant_domains)
                else:
                    entry["outbound"] += 1
                    if sender_domain in tenant_domains:
                        entry["staff"].add(message["sender"])
                if message["subject"] and message["subject"] not in entry["subjects"]:
                    entry["subjects"].append(message["subject"][:200])
                entry["payment_themed"] |= bool(PAYMENT.search(message["subject"]))
                entry["evidence"] = (entry["evidence"] + message["events"][:3])[:30]
                break
    out = []
    for entry in found.values():
        entry["addresses"] = sorted(entry["addresses"])
        entry["staff"] = sorted(entry["staff"])
        entry["subjects"] = entry["subjects"][:10]
        entry["severity"] = "high" if entry["payment_themed"] or entry["outbound"] else "medium"
        out.append(entry)
    return sorted(out, key=lambda e: (e["severity"] != "high", e["first_seen"], e["domain"]))


def money_at_risk(traced: list[dict[str, Any]], found: list[dict[str, Any]], tenant_domains: set[str]) -> dict[str, Any]:
    """Counterparties to call: from the compromised accounts' outbound fraud mail and from lookalike conversations."""
    parties: dict[str, dict[str, Any]] = {}

    def add(address: str, role: str, when: str, subject: str | None, evidence: list[str], how: str) -> None:
        row = parties.setdefault(address, {"party": address, "domain": _domain(address), "roles": [], "first": when,
                                           "last": when, "subjects": [], "evidence": [], "action": how})
        if role not in row["roles"]:
            row["roles"].append(role)
        row["first"], row["last"] = min(row["first"], when), max(row["last"], when)
        if subject and subject not in row["subjects"]:
            row["subjects"].append(subject[:200])
        row["evidence"] = (row["evidence"] + evidence)[:20]

    for message in traced:
        subject = message.get("subject") or ""
        if not PAYMENT.search(subject):
            continue
        for recipient in message["recipients"]:
            if recipient["internal"]:
                continue
            add(recipient["address"], f"received payment-themed mail from compromised {message['sender']}",
                message["time"], subject, [message["event_id"]] + message["trace_evidence"][:2],
                "Call them on a number you already have, not one from the email. Tell them not to act on any "
                "payment or bank-detail change from this mailbox, and ask whether they already paid.")
    for entry in found:
        if not entry["payment_themed"] and not entry["outbound"]:
            continue
        if entry["imitated_party"] == "a regular correspondent":
            add(f"*@{entry['imitates']}", f"impersonated by {entry['domain']}", entry["first_seen"],
                (entry["subjects"] or [None])[0], entry["evidence"][:3],
                "Call your usual contact there on a known number. Confirm the bank details on file and tell them a "
                "domain imitating theirs is writing to your staff. They may be compromised themselves.")
        for address in entry["addresses"]:
            add(address, f"lookalike of {entry['imitates']} ({entry['reason']})", entry["first_seen"],
                (entry["subjects"] or [None])[0], entry["evidence"][:3],
                "Do not reply or pay. Block the domain at the mail gateway and report it to its registrar.")
    rows = sorted(parties.values(), key=lambda r: (r["first"], r["party"]))
    staff = sorted({s for e in found for s in e["staff"]})
    return {
        "counterparties": rows,
        "lookalikes": found,
        "staff_in_lookalike_threads": staff,
        "summary": (f"{len(rows)} counterpart{'y' if len(rows) == 1 else 'ies'} to call about payments"
                    + (f", and {len(found)} lookalike domain{'' if len(found) == 1 else 's'} in the mail flow" if found else "") + "."
                    if rows or found else "No payment-themed attacker mail or lookalike domains in the evidence."),
        "recall_advice": ("If money was sent in the last 72 hours, call the paying bank's fraud line now and ask for "
                          "a recall, then file at ic3.gov (US) or with your national fraud reporting service. Speed "
                          "matters more than completeness." if rows else None),
    }
