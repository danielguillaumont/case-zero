"""Mailbox configuration snapshot for a synthetic tenant, as admins export it.

Replays the inbox rule and forwarding changes in the generated audit log to
find what is still configured when the logs end, adds the everyday rules
real users keep (newsletters, a manager's mail, receipts), and adds any rule
the scenario planted before the log window. Output mirrors
``Get-InboxRule | Export-Csv`` and ``Get-Mailbox | Export-Csv``.
"""

from __future__ import annotations

import csv
import io
import random
from pathlib import Path
from typing import Any

RULE_COLUMNS = ["MailboxOwnerId", "Name", "Enabled", "Priority", "Identity", "RuleIdentity", "From",
                "SubjectContainsWords", "SubjectOrBodyContainsWords", "MoveToFolder", "ForwardTo", "RedirectTo",
                "DeleteMessage", "MarkAsRead", "StopProcessingRules"]
MAILBOX_COLUMNS = ["UserPrincipalName", "PrimarySmtpAddress", "RecipientTypeDetails", "ForwardingSmtpAddress",
                   "ForwardingAddress", "DeliverToMailboxAndForward"]
EVERYDAY_RULES = [
    {"Name": "Newsletters", "From": "news@dental-supplies.example", "MoveToFolder": "Newsletters"},
    {"Name": "Receipts", "SubjectContainsWords": "receipt;order confirmation", "MoveToFolder": "Receipts"},
    {"Name": "From Dr. Chen", "From": "avery.chen@{domain}", "MoveToFolder": "Priority"},
    {"Name": "Conference", "SubjectContainsWords": "CDA 2026", "MoveToFolder": "Events", "MarkAsRead": "True"},
]


def _params(record: dict[str, Any]) -> dict[str, str]:
    return {str(p.get("Name")): str(p.get("Value")) for p in record.get("Parameters", []) if isinstance(p, dict)}


def build(ual: list[dict[str, Any]], users: list[str], domain: str, rng: random.Random,
          planted: list[dict[str, Any]] | None = None) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    """Return (rule rows, mailbox rows) as they stand at the end of ``ual``."""
    rules: dict[tuple[str, str], dict[str, str]] = {}
    forwarding: dict[str, dict[str, str]] = {}
    for record in sorted(ual, key=lambda r: r["CreationTime"]):
        operation, params, owner = record.get("Operation"), _params(record), record.get("UserId", "")
        if operation in ("New-InboxRule", "Set-InboxRule"):
            identity = params.get("Identity", "")
            owner = identity.split("\\")[0] if "\\" in identity else owner
            name = params.get("Name") or identity.split("\\")[-1]
            rules.setdefault((owner, name), {}).update(params, Name=name)
        elif operation == "Remove-InboxRule":
            identity = params.get("Identity", "")
            rules.pop((identity.split("\\")[0], identity.split("\\")[-1]), None)
        elif operation == "Set-Mailbox":
            target = params.get("Identity", owner)
            forwarding[target] = {"ForwardingSmtpAddress": params.get("ForwardingSmtpAddress", ""),
                                  "DeliverToMailboxAndForward": params.get("DeliverToMailboxAndForward", "False")}
    for upn in users:
        if rng.random() < 0.5:
            rule = dict(rng.choice(EVERYDAY_RULES))
            rule = {k: v.format(domain=domain) for k, v in rule.items()}
            rules.setdefault((upn, rule["Name"]), rule)
    for plant in planted or []:
        rules[(plant["owner"], plant["Name"])] = {k: v for k, v in plant.items() if k != "owner"}

    rows = []
    for priority, ((owner, name), params) in enumerate(sorted(rules.items()), 1):
        rule_id = params.get("RuleIdentity") or str(rng.getrandbits(63))
        if (owner, name) in {(p["owner"], p["Name"]) for p in planted or []}:
            rule_id = next(p["RuleIdentity"] for p in planted or [] if (p["owner"], p["Name"]) == (owner, name))
        rows.append({
            "MailboxOwnerId": owner, "Name": name, "Enabled": "True", "Priority": str(priority),
            "Identity": f"{owner}\\{rule_id}", "RuleIdentity": rule_id, "From": params.get("From", ""),
            "SubjectContainsWords": params.get("SubjectContainsWords", ""),
            "SubjectOrBodyContainsWords": params.get("SubjectOrBodyContainsWords", ""),
            "MoveToFolder": f"{owner}:\\{params['MoveToFolder']}" if params.get("MoveToFolder") else "",
            "ForwardTo": params.get("ForwardTo", ""), "RedirectTo": params.get("RedirectTo", ""),
            "DeleteMessage": params.get("DeleteMessage", "False"), "MarkAsRead": params.get("MarkAsRead", "False"),
            "StopProcessingRules": params.get("StopProcessingRules", "False"),
        })
    mailboxes = []
    for upn in users:
        forward = forwarding.get(upn, {})
        address = forward.get("ForwardingSmtpAddress", "")
        mailboxes.append({
            "UserPrincipalName": upn, "PrimarySmtpAddress": upn, "RecipientTypeDetails": "UserMailbox",
            "ForwardingSmtpAddress": address if address.lower() not in ("", "$null", "null") else "",
            "ForwardingAddress": "", "DeliverToMailboxAndForward": forward.get("DeliverToMailboxAndForward", "False"),
        })
    return rows, mailboxes


def write(rules: list[dict[str, str]], mailboxes: list[dict[str, str]], evidence: Path) -> None:
    folder = evidence / "MailboxConfiguration"
    folder.mkdir(parents=True, exist_ok=True)
    for name, columns, rows in (("InboxRules.csv", RULE_COLUMNS, rules), ("Mailboxes.csv", MAILBOX_COLUMNS, mailboxes)):
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=columns, lineterminator="\r\n")
        writer.writeheader()
        writer.writerows(rows)
        (folder / name).write_text(buffer.getvalue(), encoding="utf-8-sig", newline="")
