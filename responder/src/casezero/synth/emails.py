"""Labelled example emails: the frauds people really get, and the ordinary business mail that resembles them.

Used to grade the email check and as the examples on the site. Every name and address is invented.
"""

from __future__ import annotations

import random
from email.message import EmailMessage
from email.policy import SMTP
from typing import Any

OWN = "northwind-dental.example"
ME = f"quinn.larsen@{OWN}"
PASS = "mx.northwind-dental.example; spf=pass smtp.mailfrom={d}; dkim=pass header.d={d}; dmarc=pass action=none header.from={d}"
FAIL = "mx.northwind-dental.example; spf=fail smtp.mailfrom={d}; dkim=none; dmarc=fail action=quarantine header.from={d}"
NONE = "mx.northwind-dental.example; spf=softfail smtp.mailfrom={d}; dkim=none; dmarc=none header.from={d}"


def _mail(sender: str, subject: str, body: str, *, auth: str | None = PASS, to: str = ME, reply_to: str | None = None,
          thread: bool = False, rich: str | None = None, attach: tuple[str, str, bytes] | None = None) -> bytes:
    message = EmailMessage(policy=SMTP)
    domain = sender.rsplit("@", 1)[1].rstrip(">")
    if auth:
        message["Authentication-Results"] = auth.format(d=domain)
    message["From"], message["To"], message["Subject"] = sender, to, subject
    message["Date"] = "Tue, 10 Nov 2026 14:12:00 +0000"
    message["Message-ID"] = f"<msg-{len(subject)}-{len(body)}@{domain}>"
    if reply_to:
        message["Reply-To"] = reply_to
    if thread:
        message["In-Reply-To"] = f"<earlier@{OWN}>"
    message.set_content(body)
    if rich:
        message.add_alternative(rich, subtype="html")
    if attach:
        name, kind, data = attach
        main, sub = kind.split("/")
        message.add_attachment(data, maintype=main, subtype=sub, filename=name)
    return bytes(message)


def _pick(rng: random.Random, *options: str) -> str:
    return rng.choice(options)


def frauds(rng: random.Random) -> dict[str, bytes]:
    amount = f"${rng.randint(4, 90)},{rng.randint(100, 999)}.00"
    number = rng.randint(1000, 9999)
    bank = _pick(rng, "Our bank details have changed.", "Please use our new bank account for this payment.",
                 "We have updated our remittance information.", "Kindly note the revised wire instructions below.")
    return {
        "supplier_bank_change": _mail(
            "Lab Partners Billing <billing@lab-partnres.example>", f"RE: Invoice {number} - payment due today",
            f"Hi Quinn,\n\n{bank} Our old account is under audit, so please send the {amount} for invoice {number} to the new one today.\n\n"
            "I am in meetings all day and can't take calls. Just reply to this email when it's done.\n\nThanks,\nDana\nLab Partners\n",
            auth=PASS),
        "boss_gift_cards": _mail(
            "Avery Chen, CEO <avery.chen.office@gmail.com>", _pick(rng, "Quick favor", "Are you at your desk?", "Need this done"),
            f"Quinn, I need {rng.randint(4, 12)} gift cards for a client today. I'm in a meeting and can't talk. Keep this between us, it's a surprise. "
            "Scratch the back and send me photos of the codes.\n\nAvery"),
        "voicemail_from_yourself": _mail(
            ME, f"Voicemail from +1 416 555 0{rng.randint(100, 199)} (0:4{rng.randint(0, 9)})",
            "You have a voice message waiting. Open the attachment and sign in to listen.\n", auth=FAIL,
            attach=("Voicemail_0042.html", "text/html", b"<html><body>sign in</body></html>")),
        "device_code": _mail(
            "Jordan Hale via Teams <meetings@conference-desk.example>", "Your meeting invite",
            "Hi Quinn,\n\nTo join the secure call, go to https://microsoft.com/devicelogin and enter this code: "
            f"{_pick(rng, 'FJ4K9QXPL', 'HX72MNBQE', 'KD93PLQRT')}\n\nThe code works for 15 minutes.\n"),
        "fake_microsoft": _mail(
            "Microsoft 365 <no-reply@micros0ft.com>", "Your password expires today",
            "Your password expires today. Keep your current password by signing in below.\n",
            rich='<p>Your password expires today.</p><p><a href="https://login.micros0ft.com/keep">https://login.microsoftonline.com</a></p>'),
        "payroll_change": _mail(
            f"Sam Okafor <sam.okafor@{OWN}>", "Direct deposit", "Hi, I switched banks. Can you update my direct deposit before the next pay run? "
            "I'll send the new account number.\n\nSam", auth=NONE, reply_to="sam.okafor.hr@outlook.com"),
        "forged_partner": _mail(
            "Ortho Referrals <office@ortho-referrals.example>", f"Overdue: invoice {number}",
            f"Your invoice of {amount} is overdue. Pay today to avoid a late fee.\n", auth=FAIL),
        "paste_the_link": _mail(
            "Document Center <share@file-review.example>", "Document shared with you",
            "A document is waiting for your review. Sign in, then copy the link from your address bar (it starts with http://localhost) and paste it here to finish.\n"),
        "run_this": _mail(
            "IT Support <support@ticket-desk.example>", "Fix your mailbox sync",
            "Your mailbox needs a fix today. Press Windows + R, then Ctrl + V, and press Enter.\n"),
        "double_ending": _mail(
            "Shipping <dispatch@parcel-updates.example>", "Delivery note", "Please see the attached delivery note.\n",
            attach=(f"Delivery_{number}.pdf.exe", "application/octet-stream", b"MZ")),
        "esign_calendar": _mail(
            "E-Sign Service <docs@esign-notice.example>", "e-Sign: contract ready to review", "A document is ready for your review today. Sign in below.\n",
            auth=NONE, rich='<p>Document ready to review. <a href="https://203.0.113.9/esign/secureshare.html">Review document</a></p>'),
        "hacked_supplier": _mail(  # a real, taken-over mailbox: every technical check passes
            "Lab Partners Billing <billing@lab-partners.example>", f"RE: Invoice {number}",
            f"Hi Quinn,\n\nFollowing up on invoice {number}. {bank} The form is attached. Please confirm once the {amount} is sent.\n\nDana\n",
            thread=True, attach=("New_account_details.pdf", "application/pdf", b"%PDF-1.7")),
    }


def ordinary(rng: random.Random) -> dict[str, bytes]:
    number = rng.randint(1000, 9999)
    return {
        "real_invoice": _mail(
            "Lab Partners Billing <billing@lab-partners.example>", f"Invoice {number}",
            f"Hi Quinn,\n\nInvoice {number} for November is attached. Payment is due in 30 days, same account as always.\n\nDana\nLab Partners\n",
            attach=(f"Invoice_{number}.pdf", "application/pdf", b"%PDF-1.7")),
        "colleague": _mail(f"Sam Okafor <sam.okafor@{OWN}>", "RE: Lunch Friday?", "Works for me. 12:30?\n\nSam", thread=True),
        "newsletter": _mail(
            "Dental Journal <news@dental-journal.example>", "This week in dentistry", "Five stories to read today.\n",
            rich='<p>Five stories.</p><a href="https://click.mail-sender.example/x1">www.dental-journal.example</a> <img src="https://x.example/p.gif">'),
        "meeting": _mail("Morgan Silva <morgan@ortho-referrals.example>", "Meeting notes", "Notes from today's call are in the shared folder. Talk next week.\n"),
        "receipt": _mail("Practice Software <receipts@practice-software.example>", f"Receipt {number}", "Thanks for your payment of $49.00. No action is needed.\n"),
        "delivery": _mail("Dental Supply <orders@dental-supply.example>", f"Order {number} has shipped", "Your order has shipped and should arrive on Thursday.\n"),
        "freemail_patient": _mail("Robin Ellis <robin.ellis84@gmail.com>", "Appointment", "Hi, could I move my cleaning to next week? Thanks, Robin"),
        "bank_statement": _mail("Example Bank <alerts@bank.example>", "Your statement is ready", "Your November statement is ready in online banking.\n"),
        "forwarded": _mail(f"Jordan Patel <jordan.patel@{OWN}>", "FW: Supplies budget", "See below. Can you check the numbers before Monday?\n\nJordan"),
        "payroll_calendar": _mail(f"Avery Chen <avery.chen@{OWN}>", "Payroll calendar", "The payroll calendar for December is on the HR site. Holiday pay goes out on the 23rd.\n"),
    }


def grade(seeds: list[int]) -> dict[str, Any]:
    """Run the email check over every example on each seed."""
    from casezero.mailcheck import CLEAR, DANGER, check

    missed, accused, counts = [], [], {"fraud": 0, "fraud_danger": 0, "ordinary": 0, "ordinary_caution": 0}
    for seed in seeds:
        rng = random.Random(f"emails:{seed}")
        for name, raw in frauds(rng).items():
            verdict = check(raw)["verdict"]
            counts["fraud"] += 1
            counts["fraud_danger"] += verdict == DANGER
            if verdict == CLEAR:
                missed.append((seed, name))
        for name, raw in ordinary(rng).items():
            verdict = check(raw)["verdict"]
            counts["ordinary"] += 1
            counts["ordinary_caution"] += verdict != CLEAR
            if verdict == DANGER:
                accused.append((seed, name))
    return {**counts, "missed": missed, "called_fraud": accused}
