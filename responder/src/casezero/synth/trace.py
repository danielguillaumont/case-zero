"""A message trace to go with a synthetic tenant.

Every ``Send`` in the audit log gets traced recipients: colleagues and
partners for normal mail, customers' accounts-payable inboxes for invoice
fraud, and colleagues for internal phishing, including the second victim in
``aitm_spread``. Inbound mail from outside adds the noise a real trace has.
It is written in the ``Get-MessageTraceV2 | Export-Csv`` shape.

It uses its own random stream and is only written on request, so tenants and
datasets generated without it are unchanged.
"""

from __future__ import annotations

import csv
import io
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

FIELDS = ["Received", "SenderAddress", "RecipientAddress", "Subject", "Status", "ToIP", "FromIP", "Size", "MessageId",
          "MessageTraceId"]
PARTNERS = ["orders@dental-supply.example", "billing@lab-partners.example", "office@ortho-referrals.example",
            "support@practice-software.example"]
CUSTOMERS = ["ap@clinic-north.example", "accounts@smile-group.example", "finance@family-dental.example",
             "payables@bright-teeth.example", "ap@kids-dentistry.example"]
PARTNER_SUBJECTS = ["Order confirmation", "Lab results ready", "Referral", "Invoice", "Statement", "Delivery update"]
NEWSLETTERS = ["news@dental-journal.example", "noreply@conference.example", "alerts@bank.example"]


def _when(text: str) -> datetime:
    return datetime.strptime(text.rstrip("Z"), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)


def _us(moment: datetime) -> str:
    """The en-US format Export-Csv writes for a DateTime."""
    hour = moment.hour % 12 or 12
    return f"{moment.month}/{moment.day}/{moment.year} {hour}:{moment.minute:02d}:{moment.second:02d} " \
           f"{'AM' if moment.hour < 12 else 'PM'}"


def build(ual: list[dict[str, Any]], truth: dict[str, Any], users: list[str], domain: str,
          rng: random.Random) -> tuple[list[dict[str, Any]], dict[str, list[str]]]:
    """Return trace rows and, per attacker Send record ID, its recipients."""
    malicious = set(truth["malicious_record_ids"]["ual"]) if truth else set()
    attack = (truth or {}).get("attack") or {}
    lure = {i for action in attack.get("actions", []) if action["type"] == "internal_phishing" for i in action["record_ids"]}
    asked = {i for action in attack.get("actions", []) if action["type"] == "payroll_request" for i in action["record_ids"]}
    second = [v["user"] for v in attack.get("additional_victims", [])]
    rows: list[dict[str, Any]] = []
    attacker_mail: dict[str, list[str]] = {}

    def add(when: datetime, sender: str, recipients: list[str], subject: str, from_ip: str | None) -> None:
        message_id = f"<{rng.getrandbits(64):016x}@{sender.rsplit('@', 1)[1]}>"
        trace_id = f"{rng.getrandbits(128):032x}"
        size = rng.randint(4_000, 90_000)
        for recipient in recipients:
            internal = recipient.endswith("@" + domain)
            rows.append({"Received": when, "SenderAddress": sender, "RecipientAddress": recipient, "Subject": subject,
                         "Status": "Delivered", "ToIP": "" if internal else f"198.51.100.{rng.randint(200, 250)}",
                         "FromIP": from_ip or "", "Size": size, "MessageId": message_id, "MessageTraceId": trace_id})

    for record in ual:
        if record.get("Operation") != "Send":
            continue
        sender = record["UserId"]
        when = _when(record["CreationTime"]) + timedelta(seconds=rng.randint(2, 40))
        subject = (record.get("Item") or {}).get("Subject") or ""
        colleagues = [u for u in users if u != sender]
        if record["Id"] in lure:
            index = sum(1 for r in attacker_mail if r in lure)  # the first lure reaches the second victim
            others = rng.sample([u for u in colleagues if u not in second], 2)
            recipients = sorted(set(others + (second if index == 0 else [])))
        elif record["Id"] in asked:
            recipients = [colleagues[0]]  # whoever runs payroll
        elif record["Id"] in malicious:
            recipients = rng.sample(CUSTOMERS, rng.randint(1, 2))
        else:
            recipients = rng.sample(colleagues, rng.randint(0, 2)) + rng.sample(PARTNERS, rng.randint(0, 1))
            recipients = recipients or [rng.choice(colleagues)]
        add(when, sender, recipients, subject, record.get("ClientIP"))
        if record["Id"] in malicious:
            attacker_mail[record["Id"]] = recipients

    start = _when(truth["window"]["start"])
    days = (_when(truth["window"]["end"]) - start).days
    for day in range(days):
        for _ in range(rng.randint(2, 5)):
            when = start + timedelta(days=day, minutes=rng.randint(0, 1439))
            add(when, rng.choice(NEWSLETTERS), [rng.choice(users)], "Weekly update", f"203.0.113.{rng.randint(100, 120)}")
        if (start + timedelta(days=day)).weekday() < 5:  # partners write in too, invoices included
            for _ in range(rng.randint(0, 2)):
                when = start + timedelta(days=day, hours=13, minutes=rng.randint(0, 480))
                add(when, rng.choice(PARTNERS), [rng.choice(users)], rng.choice(PARTNER_SUBJECTS) + f" {rng.randint(1000, 9999)}",
                    f"203.0.113.{rng.randint(121, 140)}")
    fake = attack.get("lookalike")
    if fake:
        first = _when(fake["start"])
        impostor = f"accounts@{fake['domain']}"
        for n, subject in enumerate(("Updated remittance details for invoice 4471", "RE: Updated remittance details for invoice 4471")):
            add(first + timedelta(hours=n * 20), impostor, [fake["target"]], subject, "192.0.2.199")
            attacker_mail[f"lookalike-in-{n}"] = [fake["target"]]
        for n in range(fake["replies"]):
            add(first + timedelta(hours=2 + n * 20, minutes=rng.randint(0, 50)), fake["target"], [impostor],
                "RE: Updated remittance details for invoice 4471", "198.51.100.20")
    spoof = attack.get("direct_send")
    if spoof:
        for n, target in enumerate(spoof["targets"]):
            add(_when(spoof["start"]) + timedelta(seconds=8 * n), target, [target], spoof["subject"], spoof["from_ip"])
    rows.sort(key=lambda r: (r["Received"], r["MessageTraceId"], r["RecipientAddress"]))
    for row in rows:
        row["Received"] = _us(row["Received"])
    return rows, attacker_mail


def write(rows: list[dict[str, Any]], evidence: Path) -> None:
    folder = evidence / "MessageTrace"
    folder.mkdir(parents=True, exist_ok=True)
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=FIELDS, lineterminator="\r\n")
    writer.writeheader()
    writer.writerows(rows)
    (folder / "MessageTrace.csv").write_text(buffer.getvalue(), encoding="utf-8-sig", newline="")
