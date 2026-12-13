"""Noisy tenants: the benign mess a real tenant has and the tidy synthetic one lacks.

Each pattern below is something that routinely produces false alarms in BEC
triage. All of it is benign and labelled as benign controls, so grading counts
any medium or high finding on it against precision, and any account it gets
flagged as compromised against the zero-innocent-accounts rule.

* carrier IP churn: phones that sign in from a different mobile carrier address every few hours
* a user who works through a commercial privacy VPN with hopping egress
* an executive on a week-long trip abroad, hotel and airport networks included
* a shared mailbox and its delegates
* a scripted service account (a scan-to-email copier) on a scripting user agent
* a helpdesk password reset followed by the user re-registering MFA

Noise comes from its own random stream and is only added when asked for, so the
published datasets and the base scenarios keep their exact bytes.
"""

from __future__ import annotations

import random
from datetime import timedelta
from typing import Any

CARRIER = {"asn": 64520, "org": "Example Mobile Carrier", "country": "CA", "hosting": False}
VPN = {"asn": 64521, "org": "Example Privacy VPN", "hosting": True}
CARRIER_IPS = [f"198.18.{10 + n // 50}.{1 + n % 50}" for n in range(60)]  # RFC 2544 benchmark range
VPN_IPS = {"198.18.50.1": "US", "198.18.50.2": "CA", "198.18.50.3": "US"}
TRIP_IPS = {
    "198.18.60.10": {"asn": 64522, "org": "Example London Hotel Wi-Fi", "country": "GB", "hosting": False},
    "198.18.60.20": {"asn": 64523, "org": "Example Airport Wi-Fi", "country": "GB", "hosting": False},
    "198.18.60.30": {"asn": 64524, "org": "Example UK Mobile", "country": "GB", "hosting": False},
}
SCANNER_UA = "python-requests/2.31.0"

NOISE_IP_CONTEXT: dict[str, dict[str, Any]] = {
    **{ip: dict(CARRIER) for ip in CARRIER_IPS},
    **{ip: {**VPN, "country": country} for ip, country in VPN_IPS.items()},
    **TRIP_IPS,
}


def add(tenant, context: dict[str, Any], victim: str, rng: random.Random) -> dict[str, Any]:
    """Add the noise to a generated benign tenant. Returns a summary for the ground truth."""
    from casezero.synth.tenant import (
        DAYS, DOMAIN, OFFICE_IP, OUTLOOK_DESKTOP, OUTLOOK_IOS, START, USERS, WINDOWS_CHROME,
    )

    profiles = context["profiles"]
    people = sorted(profiles)
    # Roles avoid the victim so a benign pattern never hides or explains the attack in grading.
    others = [u for u in people if u not in (victim, context["traveller"])]
    rng.shuffle(others)
    vpn_user, executive, delegate, reset_user = others[:4]
    admin = f"{USERS[0][0]}@{DOMAIN}"
    shared = f"frontdesk@{DOMAIN}"
    scanner = f"scan-copier@{DOMAIN}"
    control = "benign_control"

    workdays = [START + timedelta(days=d) for d in range(DAYS) if (START + timedelta(days=d)).weekday() < 5]

    # 1. Carrier churn on every phone: a new address every few hours.
    churn = 0
    for upn in people:
        if not profiles[upn]["phone"] or upn == victim:
            continue
        for day in workdays:
            for _ in range(rng.randint(1, 3)):
                when = day + timedelta(hours=rng.randint(11, 26), minutes=rng.randint(0, 59))
                tenant.signin(when, upn, rng.choice(CARRIER_IPS), OUTLOOK_IOS, app="Outlook Mobile",
                              interactive=False, label=control)
                churn += 1

    # 2. Privacy VPN with hopping egress, from the user's own laptop and agent.
    vpn_days = sorted(rng.sample(workdays, 5))
    for day in vpn_days:
        for hop in range(rng.randint(1, 3)):
            ip = rng.choice(list(VPN_IPS))
            when = day + timedelta(hours=13 + hop * 2, minutes=rng.randint(0, 59))
            session = tenant.new_id()
            tenant.signin(when, vpn_user, ip, OUTLOOK_DESKTOP, app="Microsoft Office",
                          device_id=profiles[vpn_user]["device"], session_id=session, label=control)
            tenant.ual_record(when, vpn_user, "UserLoggedIn", workload="AzureActiveDirectory", record_type=15, ip=ip,
                              ExtendedProperties=[{"Name": "UserAgent", "Value": OUTLOOK_DESKTOP}], label=control)
            tenant.ual_record(when + timedelta(minutes=rng.randint(2, 50)), vpn_user, "MailItemsAccessed", record_type=50,
                              ip=ip, ClientInfoString="Client=MSExchangeRPC", MailboxOwnerUPN=vpn_user, LogonType=0,
                              OperationProperties=[{"Name": "MailAccessType", "Value": "Sync"}],
                              Folders=[{"Path": "\\Inbox", "FolderItems": [{"InternetMessageId": f"<{tenant.new_id()}@{DOMAIN}>"}]}],
                              label=control)

    # 3. An executive abroad for most of a week: airport, hotel, UK mobile.
    trip_start = START + timedelta(days=rng.choice([2, 3]))
    for offset in range(5):
        day = trip_start + timedelta(days=offset)
        ip = "198.18.60.20" if offset in (0, 4) else "198.18.60.10"
        when = day + timedelta(hours=8, minutes=rng.randint(0, 120))  # morning in London
        tenant.signin(when, executive, ip, OUTLOOK_DESKTOP, app="Microsoft Office",
                      device_id=profiles[executive]["device"], label=control)
        tenant.ual_record(when, executive, "UserLoggedIn", workload="AzureActiveDirectory", record_type=15, ip=ip,
                          ExtendedProperties=[{"Name": "UserAgent", "Value": OUTLOOK_DESKTOP}], label=control)
        tenant.ual_record(when + timedelta(minutes=rng.randint(5, 120)), executive, "Send", ip=ip,
                          ClientInfoString="Client=MSExchangeRPC", MailboxOwnerUPN=executive, LogonType=0,
                          Item={"Subject": rng.choice(["Re: Q4 numbers", "Flight moved", "Re: supplier visit"])},
                          label=control)
        if profiles[executive]["phone"]:
            tenant.signin(when + timedelta(hours=rng.randint(2, 9)), executive, "198.18.60.30", OUTLOOK_IOS,
                          app="Outlook Mobile", interactive=False, label=control)

    # 4. A shared mailbox and its delegate.
    grant_day = workdays[1] + timedelta(hours=15, minutes=rng.randint(0, 59))
    tenant.ual_record(grant_day, admin, "Add-MailboxPermission", record_type=1, ip=OFFICE_IP,
                      ClientInfoString="Client=OWA", ObjectId=shared,
                      Parameters=[{"Name": "Identity", "Value": shared}, {"Name": "User", "Value": delegate},
                                  {"Name": "AccessRights", "Value": "FullAccess"}, {"Name": "InheritanceType", "Value": "All"}],
                      label=control)
    for day in workdays[2:]:
        for _ in range(rng.randint(1, 3)):
            tenant.ual_record(day + timedelta(hours=13, minutes=rng.randint(0, 480)), delegate, "MailItemsAccessed",
                              record_type=50, ip=OFFICE_IP, ClientInfoString="Client=MSExchangeRPC",
                              MailboxOwnerUPN=shared, LogonType=1,
                              OperationProperties=[{"Name": "MailAccessType", "Value": "Bind"}],
                              Folders=[{"Path": "\\Inbox", "FolderItems": [{"InternetMessageId": f"<{tenant.new_id()}@{DOMAIN}>"}]}],
                              label=control)

    # 5. The copier's scan-to-email account: a scripting agent, every working day, from the office.
    for day in workdays:
        for scan in range(rng.randint(1, 4)):
            when = day + timedelta(hours=13 + scan * 2, minutes=rng.randint(0, 59))
            tenant.signin(when, scanner, OFFICE_IP, SCANNER_UA, app="Office 365 Exchange Online", interactive=False,
                          auth_requirement="singleFactorAuthentication", label=control)
            tenant.ual_record(when + timedelta(seconds=20), scanner, "Send", ip=OFFICE_IP,
                              ClientInfoString="Client=REST;Client=RESTSystem;;", MailboxOwnerUPN=scanner, LogonType=0,
                              Item={"Subject": "Scanned document"}, label=control)

    # 6. Helpdesk reset, then the user re-registers MFA from the office the same morning.
    reset_day = rng.choice(workdays[3:-2]) + timedelta(hours=14, minutes=rng.randint(0, 30))
    tenant.audit_record(reset_day, "Reset user password", "UserManagement", actor=admin, ip=OFFICE_IP,
                        targets=[{"id": tenant.new_id(), "type": "User", "userPrincipalName": reset_user}], label=control)
    tenant.signin(reset_day + timedelta(minutes=12), reset_user, OFFICE_IP, WINDOWS_CHROME, app="OfficeHome",
                  device_id=profiles[reset_user]["device"], label=control)
    tenant.audit_record(reset_day + timedelta(minutes=15), "User registered security info", "UserManagement",
                        actor=reset_user, ip=OFFICE_IP, service="Authentication Methods",
                        targets=[{"id": tenant.new_id(), "type": "User", "displayName": reset_user,
                                  "userPrincipalName": reset_user}],
                        additional={"User-Agent": WINDOWS_CHROME, "Method": "Microsoft Authenticator"}, label=control)

    # 7. Routine tenant admin from the office: a new laptop registered, a payroll provider's inbound connector,
    # and a user moving to a new phone (old authenticator removed, new one added minutes later).
    it_day = rng.choice(workdays[1:-1]) + timedelta(hours=15, minutes=rng.randint(0, 40))
    laptop = "LAPTOP-" + "".join(rng.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(7))
    tenant.audit_record(it_day, "Register device", "Device", actor=reset_user, ip=OFFICE_IP,
                        service="Device Registration Service",
                        targets=[{"id": tenant.new_id(), "type": "Device", "displayName": laptop}],
                        additional={"Device OS": "Windows", "Device Trust Type": "AzureAd"}, label=control)
    tenant.ual_record(it_day + timedelta(minutes=50), admin, "New-InboundConnector", record_type=1, ip=OFFICE_IP,
                      ObjectId="Payroll provider",
                      Parameters=[{"Name": "Name", "Value": "Payroll provider"}, {"Name": "ConnectorType", "Value": "Partner"},
                                  {"Name": "SenderDomains", "Value": "payroll-partner.example"},
                                  {"Name": "RequireTls", "Value": "True"}], label=control)
    phone_day = rng.choice(workdays[2:]) + timedelta(hours=13, minutes=rng.randint(0, 40))
    for minutes, activity, method in ((0, "User deleted security info", "Microsoft Authenticator"),
                                      (6, "User registered security info", "Microsoft Authenticator - Pixel 9")):
        tenant.audit_record(phone_day + timedelta(minutes=minutes), activity, "UserManagement", actor=delegate,
                            ip=OFFICE_IP, service="Authentication Methods",
                            targets=[{"id": tenant.new_id(), "type": "User", "userPrincipalName": delegate}],
                            additional={"Method": method}, label=control)

    return {"carrier_signins": churn, "vpn_user": vpn_user, "executive": executive, "delegate": delegate,
            "shared_mailbox": shared, "service_account": scanner, "reset_user": reset_user}
