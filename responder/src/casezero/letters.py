"""Draft letters from a case: never sent, every fact taken from the case.

``case-zero letters <report folder>`` writes to ``letters/``:

* one warning per outside party: everyone outside the organisation who got
  mail from a compromised account, and every partner whose domain an attacker
  imitated. Plain text and an unsent ``.eml`` that opens in Outlook or Apple
  Mail as a draft;
* one notice for staff who got the attacker's mail, the phishing email, or a
  message from a lookalike domain;
* ``incident-summary.md`` for the insurer or counsel: what happened, when, which
  accounts, how they got in, what was read and sent, what was done and what is
  still unknown, with the case's evidence IDs beside each part.

Case Zero sends nothing. Text from the evidence (subjects, addresses) is cut
to one line and stripped of control characters before it goes into a draft.
"""

from __future__ import annotations

import re
from email.message import EmailMessage
from email.policy import SMTP
from pathlib import Path
from typing import Any

from casezero import __version__

_CONTROL = re.compile(r"[\x00-\x1f\x7f  ]")
_ADDRESS = re.compile(r"^[A-Za-z0-9._%+'-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}$")
_SAFE = re.compile(r"[^a-z0-9._@-]+")
NOT_ADVICE = ("This summary is not legal advice. Whether you must notify a regulator, a data protection authority, "
              "your customers or the people whose data was in the mailbox depends on where you and they are, and on "
              "what the mailbox held. Ask counsel or your insurer's breach coach.")


def line(value: Any, limit: int = 200) -> str:
    text = _CONTROL.sub(" ", str(value if value is not None else "")).strip()
    return text[:limit] + ("..." if len(text) > limit else "")


def day(stamp: str | None) -> str:
    return line(stamp).replace("T", " ").replace("Z", " UTC") if stamp else "an unknown time"


def _address(value: str | None) -> str | None:
    return value if value and _ADDRESS.match(value) else None


def _org(case: dict[str, Any], org: str | None) -> str:
    if org:
        return line(org, 120)
    domains = case["scope"].get("tenant_domains") or []
    return domains[0] if domains else "our organisation"


def _compromised(case: dict[str, Any]) -> list[dict[str, Any]]:
    return [a for a in case["accounts"] if a["verdict"] in ("confirmed", "likely") and a.get("user")
            and not str(a["user"]).startswith("host:")]


def _window(accounts: list[dict[str, Any]]) -> tuple[str | None, str | None]:
    firsts = [a["first_attacker_activity"] for a in accounts if a.get("first_attacker_activity")]
    lasts = [a["last_attacker_activity"] for a in accounts if a.get("last_attacker_activity")]
    return (min(firsts) if firsts else None, max(lasts) if lasts else None)


def external_parties(case: dict[str, Any]) -> list[dict[str, Any]]:
    """Who outside gets a letter, and why: they got the attacker's mail, or their name was imitated."""
    parties: dict[str, dict[str, Any]] = {}
    for person in case.get("notify", {}).get("people", []):
        if person.get("internal"):
            continue
        entry = parties.setdefault(person["address"], {"address": person["address"], "domain": None, "kind": "received",
                                                       "subjects": [], "senders": [], "first": person.get("first"),
                                                       "evidence": []})
        entry["subjects"] += person.get("subjects", [])
        entry["senders"] += person.get("senders", [])
        entry["evidence"] += person.get("evidence", [])
    for row in (case.get("money") or {}).get("counterparties", []):
        roles = " ".join(row.get("roles", []))
        if roles.startswith("lookalike of"):
            continue  # the attacker's own domain gets no letter
        if "impersonated by" in roles:
            imitator = roles.split("impersonated by", 1)[1].split()[0].strip(";,")
            parties[row["party"]] = {"address": None, "domain": row["domain"], "kind": "imitated",
                                     "imitator": imitator, "subjects": row.get("subjects", []), "senders": [],
                                     "first": row.get("first"), "evidence": row.get("evidence", [])}
        elif row["party"] not in parties:
            parties[row["party"]] = {"address": row["party"] if "@" in row["party"] and "*" not in row["party"] else None,
                                     "domain": row["domain"], "kind": "received", "subjects": row.get("subjects", []),
                                     "senders": [], "first": row.get("first"), "evidence": row.get("evidence", [])}
    for entry in parties.values():
        entry["subjects"] = sorted(set(line(s, 120) for s in entry["subjects"] if s))[:5]
        entry["senders"] = sorted(set(entry["senders"]))
    return sorted(parties.values(), key=lambda p: (p["kind"], p["address"] or p["domain"] or ""))


def external_letter(case: dict[str, Any], party: dict[str, Any], org: str, contact: str | None) -> tuple[str, str]:
    first, last = _window(_compromised(case))
    reach = f"\nYou can reach us at {line(contact, 160)}.\n" if contact else ""
    subjects = "".join(f"\n  - {s}" for s in party["subjects"])
    if party["kind"] == "imitated":
        subject = f"Someone is imitating {party['domain']} in email to {org}"
        body = (f"Hello,\n\nWe are writing from {org} to let you know that someone has been emailing our staff from "
                f"{party['imitator']}, a domain made to look like yours ({party['domain']}), starting {day(party['first'])}."
                + (f" The messages were about:{subjects}\n" if subjects else "\n")
                + "\nWe are checking whether any of them were acted on. Two things we would ask of you:\n\n"
                  "1. Please confirm your bank details with us by phone, on a number we both already have, before we "
                  "make the next payment to you.\n"
                  "2. The sender knew enough about our business with you to write convincingly. It is worth checking "
                  "whether one of your own mailboxes has been accessed.\n"
                + f"{reach}\n\nThank you,\n{org}\n")
        return subject, body
    senders = ", ".join(party["senders"]) or "one of our mailboxes"
    subject = f"Please ignore payment instructions sent from {org} email"
    body = (f"Hello,\n\nAn unauthorised person had access to an email account at {org}"
            + (f" between {day(first)} and {day(last)}" if first else "")
            + f". You received mail from {senders} during that time"
            + (f", starting {day(party['first'])}" if party.get("first") else "")
            + (f". The messages were about:{subjects}\n" if subjects else ".\n")
            + "\nPlease do not act on any request in those messages to pay, change bank details, open attachments or "
              "sign in. If you need to confirm anything we sent, call us on a number you already have, not one from an "
              "email.\n\nIf you have already made a payment based on one of these messages, contact your bank's fraud "
              "line today and ask them to recall it. The sooner, the better the chance.\n"
            + f"{reach}\n\nWe are sorry for the trouble.\n{org}\n")
    return subject, body


def staff_recipients(case: dict[str, Any]) -> dict[str, list[str]]:
    """Internal people and why each gets the notice."""
    compromised = {a["user"] for a in _compromised(case)}
    reasons: dict[str, list[str]] = {}
    for person in case.get("notify", {}).get("people", []):
        if person.get("internal") and person["address"] not in compromised:
            reasons.setdefault(person["address"], []).append("attacker_mail")
    for click in case.get("clicks") or []:
        for address in click.get("also_received", []):
            if address not in compromised:
                reasons.setdefault(address, []).append("lure")
    for address in (case.get("money") or {}).get("staff_in_lookalike_threads", []):
        reasons.setdefault(address, []).append("lookalike")
    return {k: sorted(set(v)) for k, v in sorted(reasons.items())}


def staff_notice(case: dict[str, Any], org: str, contact: str | None) -> tuple[str, str] | None:
    recipients = staff_recipients(case)
    if not recipients:
        return None
    accounts = sorted({a["user"] for a in _compromised(case)})
    first, last = _window(_compromised(case))
    parts = [f"Hello,\n\nWe are dealing with an email security incident at {org}. Please read this before you open, "
             "answer or act on any of the messages below.\n"]
    if accounts:
        parts.append(f"* Messages from {', '.join(accounts)}"
                     + (f" between {day(first)} and {day(last)}" if first else "")
                     + " may have been sent by an attacker, not by your colleague. Don't open their links or "
                       "attachments, and don't act on payment or bank-detail requests in them.")
    for click in case.get("clicks") or []:
        email = click.get("email")
        if email:
            parts.append(f"* The email from {line(email['sender'])} with the subject \"{line(email['subject'], 120)}\" "
                         f"({day(email['received'])}) is a phishing email. If you clicked its link and entered your "
                         "password, tell us now. Then delete it.")
    for entry in (case.get("money") or {}).get("lookalikes", []):
        parts.append(f"* Mail from {line(entry['domain'])} imitates {line(entry['imitates'])}. Don't reply to it or "
                     "pay anything it asks for. Call the real company on a number you already have.")
    parts.append("\nIf you did any of these things, don't be embarrassed: tell us"
                 + (f" ({line(contact, 160)})" if contact else "") + " so we can act quickly.\n\nThank you.\n")
    return "Security notice: suspicious email to watch out for", "\n".join(parts)


def _cite(ids: list[str], limit: int = 6) -> str:
    ids = [i for i in ids if i][:limit]
    return f"\n\n_Evidence: {', '.join(f'`{i}`' for i in ids)}_" if ids else ""


def incident_summary(case: dict[str, Any], org: str) -> str:
    accounts = _compromised(case)
    first, last = _window(accounts)
    out = [f"# Incident summary: {org}", "",
           f"Prepared from Case Zero {__version__}, case fingerprint `{case.get('case_sha256')}`, covering logs from "
           f"{day(case['scope'].get('first_event'))} to {day(case['scope'].get('last_event'))} "
           f"({case['scope'].get('events')} records). Every statement below comes from that case file and names the "
           "records behind it. Where the logs can't answer, this says so.", "",
           "## What happened", "", f"**{case['verdict_text']}.**"]
    if accounts:
        out[-1] += (f" {len(accounts)} account(s) were accessed by an unauthorised person"
                    + (f" between {day(first)} and {day(last)}." if first else "."))
    else:
        out[-1] += " No account shows confirmed or likely unauthorised access in these logs."
    clicks = case.get("clicks") or []
    for click in clicks:
        email = click.get("email")
        out += ["", f"It started when {click['user']} visited a phishing page on {line(click['host'])} at "
                    f"{day(click['visited'])}" + (f", {click['minutes_before_signin']} minutes before the attacker "
                    "first signed in" if click.get("minutes_before_signin") is not None else "")
                    + (f". The link came in an email from {line(email['sender'])}, \"{line(email['subject'], 120)}\"."
                       if email else ".") + _cite(click.get("evidence", []))]
    for account in accounts:
        answers = account["answers"]
        out += ["", f"## Account: {account['user']}", "", f"Verdict: {account['verdict_text']}."]
        for key, label in (("first_access", "How they got in"), ("mfa_bypass", "How multi-factor authentication was "
                           "passed"), ("persistence", "What they set up to stay"), ("touched", "What they did"),
                           ("read", "What they read"), ("still_active", "Is access still open")):
            answer = answers.get(key) or {}
            if answer.get("answer") and answer["answer"] != "Not applicable.":
                out += ["", f"**{label}.** {line(answer['answer'], 1200)}{_cite(answer.get('evidence', []))}"]
    notify = case.get("notify") or {}
    people = notify.get("people", [])
    out += ["", "## Who received the attacker's mail", ""]
    if people:
        external = [p for p in people if not p.get("internal")]
        out.append(f"{len(people)} recipient(s): {len(external)} outside the organisation and "
                   f"{len(people) - len(external)} inside. The full list is in `notify.csv`."
                   + _cite([i for p in people for i in p.get("evidence", [])]))
    elif not notify.get("trace_present"):
        out.append("Unknown: no message trace was provided, so recipients can't be listed.")
    else:
        out.append("No recipients of attacker mail in the message trace.")
    money = case.get("money") or {}
    if money.get("counterparties") or money.get("lookalikes"):
        out += ["", "## Money at risk", "", line(money.get("summary"), 1200)
                + _cite([i for r in money.get("counterparties", []) for i in r.get("evidence", [])])]
    out += ["", "## What the logs cannot tell us", ""]
    out += [f"* **{line(n['topic'])}.** {line(n['detail'], 600)}" for n in case.get("cannot_determine", [])] or ["* Nothing noted."]
    out += ["", "## Integrity", "",
            f"* Case fingerprint: `{case.get('case_sha256')}`. Re-running Case Zero {__version__} on the same evidence "
            "gives the same fingerprint.",
            f"* Evidence files: {len(case['scope'].get('files', []))}, each with its SHA-256 in `case.json`. "
            "`case-zero bundle` writes a signed chain-of-custody record.",
            "", "---", "", NOT_ADVICE, ""]
    return "\n".join(out)


def eml(to: list[str], subject: str, body: str) -> bytes:
    message = EmailMessage(policy=SMTP)
    message["Subject"] = line(subject, 200)
    valid = [a for a in to if _address(a)]
    if valid:
        message["To"] = ", ".join(valid)
    message["X-Unsent"] = "1"
    message.set_content(body)
    return bytes(message)


def write_letters(case: dict[str, Any], out: Path, org: str | None = None, contact: str | None = None) -> list[str]:
    out.mkdir(parents=True, exist_ok=True)
    name = _org(case, org)
    written = []
    index = ["# Draft letters", "", f"Drafted by Case Zero {__version__}. Nothing has been sent. Read each one, fix "
             "anything that isn't right, and send it yourself. The `.eml` files open as drafts in Outlook or Apple Mail.",
             ""]
    parties = external_parties(case)
    if parties:
        (out / "external").mkdir(exist_ok=True)
        index += ["## Outside the organisation", ""]
    for party in parties:
        subject, body = external_letter(case, party, name, contact)
        stem = _SAFE.sub("_", (party["address"] or party["domain"] or "party").lower()).strip("._")
        (out / "external" / f"{stem}.txt").write_text(f"Subject: {subject}\n\n{body}", encoding="utf-8")
        (out / "external" / f"{stem}.eml").write_bytes(eml([party["address"]] if party["address"] else [], subject, body))
        written += [f"external/{stem}.txt", f"external/{stem}.eml"]
        who = party["address"] or f"your usual contact at {party['domain']}"
        why = ("their domain was imitated" if party["kind"] == "imitated" else "they received mail from a compromised account")
        index.append(f"- `external/{stem}.txt`: to {who}, because {why}.")
    notice = staff_notice(case, name, contact)
    if notice:
        recipients = staff_recipients(case)
        subject, body = notice
        (out / "staff-notice.txt").write_text(f"Subject: {subject}\n\n{body}", encoding="utf-8")
        (out / "staff-notice.eml").write_bytes(eml(list(recipients), subject, body))
        written += ["staff-notice.txt", "staff-notice.eml"]
        index += ["", "## Staff", "", f"- `staff-notice.txt`: to {len(recipients)} colleague(s): {', '.join(recipients)}."]
    (out / "incident-summary.md").write_text(incident_summary(case, name), encoding="utf-8")
    written.append("incident-summary.md")
    index += ["", "## Insurer or counsel", "", "- `incident-summary.md`: what happened, with the evidence behind each part.",
              "", NOT_ADVICE, ""]
    (out / "README.md").write_text("\n".join(index), encoding="utf-8")
    return ["README.md", *written]
