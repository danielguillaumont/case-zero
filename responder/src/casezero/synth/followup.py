"""Logs from the days after an incident, for testing ``case-zero verify``.

``write_followup(truth, out, outcome, seed)`` writes three days of ordinary
activity after the incident window, plus the responder's cleanup:

* ``full``: sessions revoked, password reset and every persistence item removed;
* ``partial``: sessions revoked and password reset, but persistence left in
  place, and the attacker signs in again from the same infrastructure;
* ``none``: no cleanup at all.
"""

from __future__ import annotations

import json
import random
from datetime import timedelta
from pathlib import Path
from typing import Any

from casezero.synth.tenant import DOMAIN, DAYS, OFFICE_IP, OUTLOOK_DESKTOP, START, USERS, WINDOWS_CHROME, Tenant

OUTCOMES = ("full", "partial", "none")


def write_followup(truth: dict[str, Any], out: Path, outcome: str, seed: int = 1) -> dict[str, Any]:
    if outcome not in OUTCOMES:
        raise ValueError(f"outcome must be one of {', '.join(OUTCOMES)}")
    attack = truth["attack"] or {}
    tenant = Tenant(rng=random.Random(f"followup:{truth['scenario']}:{truth['seed']}:{outcome}:{seed}"))
    day0 = START + timedelta(days=DAYS)
    admin = f"{USERS[0][0]}@{DOMAIN}"
    victims = [{"user": truth["victim"], "persistence": attack.get("persistence", [])},
               *attack.get("additional_victims", [])]

    for day in range(3):
        for handle, _ in USERS:
            upn = f"{handle}@{DOMAIN}"
            start = day0 + timedelta(days=day, hours=13, minutes=tenant.rng.randint(0, 60))
            tenant.signin(start, upn, OFFICE_IP, OUTLOOK_DESKTOP, app="Microsoft Office")
            tenant.ual_record(start + timedelta(minutes=30), upn, "Send", ip=OFFICE_IP, ClientInfoString="Client=MSExchangeRPC",
                              MailboxOwnerUPN=upn, LogonType=0, Item={"Subject": "Re: schedule"})

        tenant.audit_record(day0 + timedelta(days=day, hours=15), "Add member to group", "GroupManagement", actor=admin,
                            ip=OFFICE_IP, targets=[{"id": tenant.new_id(), "type": "User",
                                                    "userPrincipalName": f"{USERS[(day + 2) % len(USERS)][0]}@{DOMAIN}"}])

    when = day0 + timedelta(hours=14)
    for victim in victims if outcome != "none" else []:
        user = victim["user"]
        tenant.audit_record(when, "Invalidate all refresh tokens for a user", "UserManagement", actor=admin, ip=OFFICE_IP,
                            targets=[{"id": tenant.new_id(), "type": "User", "userPrincipalName": user}])
        tenant.audit_record(when + timedelta(minutes=2), "Reset user password", "UserManagement", actor=admin, ip=OFFICE_IP,
                            targets=[{"id": tenant.new_id(), "type": "User", "userPrincipalName": user}])
        if outcome == "full":
            for item in victim["persistence"]:
                _remove(tenant, item, user, admin, when + timedelta(minutes=5), truth)
            if any(a["type"] == "anonymous_sharing" for a in attack.get("actions", [])) and user == truth["victim"]:
                tenant.ual_record(when + timedelta(minutes=8), user, "AnonymousLinkRemoved", workload="OneDrive", record_type=14,
                                  ip=OFFICE_IP, UserAgent=WINDOWS_CHROME, SourceFileName="(all links from the incident)")

    if outcome == "partial" and attack.get("attacker_ips"):
        ip = attack["attacker_ips"][0]
        tenant.signin(day0 + timedelta(days=1, hours=4), truth["victim"], ip, WINDOWS_CHROME, app="OfficeHome",
                      auth_requirement="multiFactorAuthentication", mfa_method="Previously satisfied")

    evidence = out / "evidence"
    for folder, records, key in (("SignInLogs", tenant.signins, "createdDateTime"), ("AuditLogs", tenant.audit, "activityDateTime"),
                                 ("UnifiedAuditLog", tenant.ual, "CreationTime")):
        records.sort(key=lambda r, key=key: (r[key], r.get("id", r.get("Id"))))
        (evidence / folder).mkdir(parents=True, exist_ok=True)
        (evidence / folder / f"{folder}.json").write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
    return {"outcome": outcome, "victims": [v["user"] for v in victims]}


def _remove(tenant: Tenant, item: dict[str, Any], user: str, admin: str, when, truth) -> None:
    target = [{"id": tenant.new_id(), "type": "User", "userPrincipalName": user}]
    kind = item["type"]
    if kind == "inbox_rule":
        name = item.get("rule_name") or _rule_name(truth, item)
        tenant.ual_record(when, admin, "Remove-InboxRule", record_type=1, ip=OFFICE_IP, ClientInfoString="Client=PowerShell",
                          ObjectId=f"{user}\\{name}", Parameters=[{"Name": "Identity", "Value": f"{user}\\{name}"}])
    elif kind == "external_forwarding":
        tenant.ual_record(when, admin, "Set-Mailbox", record_type=1, ip=OFFICE_IP, ClientInfoString="Client=PowerShell",
                          ObjectId=user, Parameters=[{"Name": "Identity", "Value": user},
                                                     {"Name": "ForwardingSmtpAddress", "Value": "$null"},
                                                     {"Name": "DeliverToMailboxAndForward", "Value": "False"}])
    elif kind == "mfa_method_added":
        tenant.audit_record(when, "Admin deleted security info", "UserManagement", actor=admin, ip=OFFICE_IP, targets=target,
                            service="Authentication Methods")
    elif kind == "oauth_consent":
        tenant.audit_record(when, "Remove delegated permission grant", "ApplicationManagement", actor=admin, ip=OFFICE_IP,
                            targets=target)
    elif kind in ("app_credential_added", "app_owner_added"):
        tenant.audit_record(when, "Remove service principal credentials" if kind == "app_credential_added"
                            else "Remove owner from application", "ApplicationManagement", actor=admin, ip=OFFICE_IP,
                            targets=target)


def _rule_name(truth: dict[str, Any], item: dict[str, Any]) -> str:
    # The attack scenarios name their rules "." (aitm) and ".." (aitm_spread's second
    # account). Their ground truth predates a rule_name field, and adding one would
    # change the published v1 dataset, so map it from the rule's description.
    return ".." if "Conversation History" in item.get("detail", "") else "."
