"""Seeded synthetic Microsoft 365 tenant with a labeled attacker storyline.

There is no openly licensed, realistic BEC dataset, so tests and demos use
this generator. Output mirrors what Microsoft-Extractor-Suite writes (Graph
JSON for Entra logs, AuditData JSON or Purview CSV for the UAL). Every
attacker record is listed in a separate ground-truth file, and the benign
tenant deliberately contains look-alike activity (a harmless inbox rule, a
genuine business trip, mistyped passwords) so detections can be graded on
both misses and false alarms.

All addresses use documentation ranges (RFC 5737) and the ``.example``
domain, so generated data can never point at a real person or network.
"""

from __future__ import annotations

import csv
import io
import json
import random
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

DOMAIN = "northwind-dental.example"
TENANT_ID = "00000000-0000-4000-8000-00000000c0de"
START = datetime(2026, 11, 2, tzinfo=timezone.utc)  # a Monday
DAYS = 14

OFFICE_IP = "198.51.100.20"
HOME_IPS = [f"198.51.100.{n}" for n in range(101, 121)]
TRIP_IP = "203.0.113.50"  # benign business trip, US hotel network

WINDOWS_CHROME = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
OUTLOOK_IOS = "Outlook-iOS/2.0"
OUTLOOK_DESKTOP = "Microsoft Office/16.0 (Windows NT 10.0; Microsoft Outlook 16.0.18129; Pro)"

USERS = [
    ("avery.chen", "Avery Chen"),
    ("jordan.patel", "Jordan Patel"),
    ("sam.okafor", "Sam Okafor"),
    ("riley.martin", "Riley Martin"),
    ("casey.nguyen", "Casey Nguyen"),
    ("morgan.silva", "Morgan Silva"),
    ("taylor.brooks", "Taylor Brooks"),
    ("quinn.larsen", "Quinn Larsen"),
]

IP_CONTEXT: dict[str, dict[str, Any]] = {
    OFFICE_IP: {"asn": 64500, "org": "Example Metro Fibre", "country": "CA", "hosting": False},
    **{ip: {"asn": 64501, "org": "Example Home Broadband", "country": "CA", "hosting": False} for ip in HOME_IPS},
    TRIP_IP: {"asn": 64502, "org": "Example Hotel Wi-Fi", "country": "US", "hosting": False},
    "192.0.2.10": {"asn": 64510, "org": "Example Bulletproof Hosting", "country": "NL", "hosting": True},
    "192.0.2.44": {"asn": 64511, "org": "Example VPS Cloud", "country": "BR", "hosting": True},
    "192.0.2.77": {"asn": 64512, "org": "Example Serverless Platform", "country": "US", "hosting": True},
}

# Infrastructure added with the v4 scenarios. Kept apart from IP_CONTEXT so the
# v1 scenarios, and the published dataset built from them, stay byte for byte.
V2_IP_CONTEXT: dict[str, dict[str, Any]] = {
    "192.0.2.91": {"asn": 64513, "org": "Example Residential Proxy", "country": "US", "hosting": True},
    "192.0.2.120": {"asn": 64514, "org": "Example Anonymous VPN", "country": "DE", "hosting": True},
    "192.0.2.150": {"asn": 64515, "org": "Example GPU Cloud", "country": "SG", "hosting": True},
    "203.0.113.77": {"asn": 64516, "org": "Example Residential ISP", "country": "US", "hosting": False},
}
ALL_IP_CONTEXT = {**IP_CONTEXT, **V2_IP_CONTEXT}
# v11 infrastructure, kept apart so the ground truth of older scenarios keeps its exact bytes.
V11_IP_CONTEXT: dict[str, dict[str, Any]] = {
    "192.0.2.201": {"asn": 64517, "org": "Example Rented Servers", "country": "DE", "hosting": True},
    "192.0.2.202": {"asn": 64517, "org": "Example Rented Servers", "country": "DE", "hosting": True},
    "192.0.2.210": {"asn": 64518, "org": "Example Cloud Hosting", "country": "US", "hosting": True},
}
# v16 infrastructure, kept apart for the same reason.
V16_IP_CONTEXT: dict[str, dict[str, Any]] = {
    "192.0.2.220": {"asn": 64519, "org": "Example Serverless Functions", "country": "US", "hosting": True},
    "203.0.113.120": {"asn": 64520, "org": "Example Residential Proxy Pool", "country": "US", "hosting": False},
}

V1_SCENARIOS = ("clean", "aitm", "mfa_fatigue", "oauth_consent")
V2_SCENARIOS = ("device_code", "spray", "app_persistence", "aitm_spread")
V6_SCENARIOS = ("dormant_rule",)
V7_SCENARIOS = ("gws_clean", "gws_aitm", "gws_oauth")  # Google Workspace, see casezero.synth.google
OKTA_SCENARIOS = ("okta_clean", "okta_push")  # Microsoft 365 federated to Okta, see casezero.synth.okta
FRAUD_SCENARIOS = ("vendor_fraud", "direct_send")  # outside fraud with no account compromised
V11_SCENARIOS = ("device_registration", "mailflow_backdoor")  # the attacker moves beyond the mailbox
V16_SCENARIOS = ("consentfix", "helpdesk_vishing")  # the 2026 playbook: first-party app abuse, help desk vishing
V24_SCENARIOS = ("session_theft", "payroll_diversion", "mass_phish", "app_secret")  # see casezero.synth.late2026
SCENARIOS = (V1_SCENARIOS + V2_SCENARIOS + V6_SCENARIOS + V7_SCENARIOS + OKTA_SCENARIOS + FRAUD_SCENARIOS
             + V11_SCENARIOS + V16_SCENARIOS + V24_SCENARIOS)
CLEAN_SCENARIOS = ("clean", "gws_clean", "okta_clean") + FRAUD_SCENARIOS  # no account should be flagged


def _late_context(ip: str) -> dict[str, Any]:
    from casezero.synth.late2026 import V24_IP_CONTEXT

    return V24_IP_CONTEXT.get(ip) or _noise_context(ip)


def _noise_context(ip: str) -> dict[str, Any]:
    from casezero.synth.noise import NOISE_IP_CONTEXT

    return NOISE_IP_CONTEXT[ip]


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + "Z"


@dataclass
class Tenant:
    rng: random.Random
    signins: list[dict[str, Any]] = field(default_factory=list)
    ual: list[dict[str, Any]] = field(default_factory=list)
    audit: list[dict[str, Any]] = field(default_factory=list)
    graph: list[dict[str, Any]] = field(default_factory=list)  # Graph activity, only in the v24 scenarios
    malicious: dict[str, list[str]] = field(default_factory=lambda: {"entra_signin": [], "ual": [], "entra_audit": []})
    benign_controls: dict[str, list[str]] = field(
        default_factory=lambda: {"entra_signin": [], "ual": [], "entra_audit": []}
    )

    def new_id(self) -> str:
        return str(uuid.UUID(int=self.rng.getrandbits(128), version=4))

    # ------------------------------------------------------------- records

    def signin(
        self,
        when: datetime,
        upn: str,
        ip: str,
        user_agent: str,
        *,
        app: str = "Office 365 Exchange Online",
        error: int = 0,
        interactive: bool = True,
        mfa_method: str | None = None,
        auth_requirement: str = "singleFactorAuthentication",
        device_id: str | None = None,
        session_id: str | None = None,
        auth_protocol: str | None = None,
        resource: tuple[str, str] | None = None,
        event_type: str | None = None,
        label: str | None = None,
    ) -> str:
        record_id = self.new_id()
        context = ALL_IP_CONTEXT.get(ip) or V11_IP_CONTEXT.get(ip) or V16_IP_CONTEXT.get(ip) or _late_context(ip)
        reasons = {
            0: None,
            50126: "Error validating credentials due to invalid username or password.",
            500121: "Authentication failed during strong authentication request.",
            50074: "Strong Authentication is required.",
        }
        self.signins.append(
            {
                "id": record_id,
                "createdDateTime": _iso(when),
                "userPrincipalName": upn,
                "userDisplayName": upn.split("@")[0].replace(".", " ").title(),
                "appDisplayName": app,
                "appId": self._app_id(app),
                "ipAddress": ip,
                "clientAppUsed": "Browser" if "Mozilla" in user_agent or "axios" in user_agent else "Mobile Apps and Desktop clients",
                "userAgent": user_agent,
                "correlationId": self.new_id(),
                "isInteractive": interactive,
                "authenticationRequirement": auth_requirement,
                "conditionalAccessStatus": "notApplied",
                "status": {"errorCode": error, "failureReason": reasons.get(error, "Other.")},
                "location": {"city": "Toronto" if context["country"] == "CA" else None, "countryOrRegion": context["country"]},
                "autonomousSystemNumber": context["asn"],
                "deviceDetail": {
                    "deviceId": device_id or "",
                    "operatingSystem": "Windows10" if "Windows" in user_agent else "Ios" if "iOS" in user_agent else "",
                    "browser": "Chrome 131.0.0" if "Chrome" in user_agent else "",
                    "isCompliant": bool(device_id),
                },
                "mfaDetail": {"authMethod": mfa_method} if mfa_method else {},
                "riskLevelDuringSignIn": "none",
                "riskState": "none",
                "uniqueTokenIdentifier": session_id or self.new_id(),
            }
        )
        if auth_protocol:  # only v4 scenarios set it, so v1 records keep their exact bytes
            self.signins[-1]["authenticationProtocol"] = auth_protocol
            if auth_protocol == "deviceCode":
                self.signins[-1]["originalTransferMethod"] = "deviceCodeFlow"
        if resource:  # only v11 scenarios set it
            self.signins[-1]["resourceDisplayName"], self.signins[-1]["resourceId"] = resource
        if event_type:  # only v16 scenarios set it
            self.signins[-1]["signInEventTypes"] = [event_type]
        self._label("entra_signin", record_id, label)
        return record_id

    def ual_record(
        self,
        when: datetime,
        upn: str,
        operation: str,
        *,
        workload: str = "Exchange",
        record_type: int = 2,
        ip: str | None = None,
        label: str | None = None,
        **extra: Any,
    ) -> str:
        record_id = self.new_id()
        record = {
            "CreationTime": when.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S"),
            "Id": record_id,
            "Operation": operation,
            "OrganizationId": TENANT_ID,
            "RecordType": record_type,
            "ResultStatus": "Succeeded",
            "UserKey": upn,
            "UserType": 0,
            "Version": 1,
            "Workload": workload,
            "UserId": upn,
        }
        if ip:
            record["ClientIP"] = ip
        record.update(extra)
        self.ual.append(record)
        self._label("ual", record_id, label)
        return record_id

    def audit_record(
        self,
        when: datetime,
        activity: str,
        category: str,
        *,
        actor: str | None,
        ip: str | None = None,
        targets: list[dict[str, Any]],
        service: str = "Core Directory",
        additional: dict[str, str] | None = None,
        label: str | None = None,
    ) -> str:
        record_id = f"Directory_{self.new_id()}"
        self.audit.append(
            {
                "id": record_id,
                "category": category,
                "correlationId": self.new_id(),
                "result": "success",
                "resultReason": "",
                "activityDisplayName": activity,
                "activityDateTime": _iso(when),
                "loggedByService": service,
                "operationType": "Add",
                "initiatedBy": {
                    "app": None,
                    "user": {"id": self.new_id(), "userPrincipalName": actor, "ipAddress": ip or ""} if actor else None,
                },
                "targetResources": targets,
                "additionalDetails": [{"key": key, "value": value} for key, value in (additional or {}).items()],
            }
        )
        self._label("entra_audit", record_id, label)
        return record_id

    def _label(self, source: str, record_id: str, label: str | None) -> None:
        if label == "malicious":
            self.malicious[source].append(record_id)
        elif label == "benign_control":
            self.benign_controls[source].append(record_id)

    @staticmethod
    def _app_id(app: str) -> str:
        return {
            "Office 365 Exchange Online": "00000002-0000-0ff1-ce00-000000000000",
            "OfficeHome": "4765445b-32c6-49b0-83e6-1d93765276ca",
            "Microsoft Office": "d3590ed6-52b3-4102-aeff-aad2292ab01c",
            "Microsoft Authentication Broker": "29d9ed98-a469-4536-ade2-f981bc1d605e",
            "Microsoft Azure CLI": "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
            "Outlook Mobile": "27922004-5251-4030-b22d-91ecd9a37ea4",
        }.get(app, "00000000-0000-0000-0000-000000000000")


# ------------------------------------------------------------------ benign


def _benign_tenant(tenant: Tenant) -> dict[str, Any]:
    rng = tenant.rng
    profiles = {}
    for handle, _ in USERS:
        upn = f"{handle}@{DOMAIN}"
        profiles[upn] = {
            "home_ip": rng.choice(HOME_IPS),
            "device": tenant.new_id(),
            "phone": rng.random() < 0.6,
        }

    traveller = f"{USERS[3][0]}@{DOMAIN}"
    trip_days = {7, 8}

    for day in range(DAYS):
        date = START + timedelta(days=day)
        if date.weekday() >= 5:
            continue
        for upn, profile in profiles.items():
            on_trip = upn == traveller and day in trip_days
            ip = TRIP_IP if on_trip else OFFICE_IP if rng.random() < 0.7 else profile["home_ip"]
            start = date + timedelta(hours=13, minutes=rng.randint(0, 90))  # ~8-9:30 Toronto
            session = tenant.new_id()

            if rng.random() < 0.08:  # mistyped password before a good sign-in
                tenant.signin(
                    start - timedelta(minutes=2), upn, ip, WINDOWS_CHROME, app="Microsoft Office",
                    error=50126, device_id=profile["device"], label="benign_control",
                )
            tenant.signin(
                start, upn, ip, OUTLOOK_DESKTOP, app="Microsoft Office", device_id=profile["device"],
                session_id=session, label="benign_control" if on_trip else None,
            )
            tenant.ual_record(
                start, upn, "UserLoggedIn", workload="AzureActiveDirectory", record_type=15, ip=ip,
                ExtendedProperties=[{"Name": "UserAgent", "Value": OUTLOOK_DESKTOP}],
                label="benign_control" if on_trip else None,
            )
            if profile["phone"]:
                tenant.signin(
                    start + timedelta(hours=rng.randint(3, 8)), upn, profile["home_ip"], OUTLOOK_IOS,
                    app="Outlook Mobile", interactive=False,
                )

            for _ in range(rng.randint(2, 5)):
                tenant.ual_record(
                    start + timedelta(minutes=rng.randint(1, 480)), upn, "MailItemsAccessed", record_type=50,
                    ip=ip, ClientInfoString="Client=MSExchangeRPC", MailboxOwnerUPN=upn, LogonType=0,
                    OperationProperties=[{"Name": "MailAccessType", "Value": "Sync"}],
                    Folders=[{"Path": "\\Inbox", "FolderItems": [{"InternetMessageId": f"<{tenant.new_id()}@{DOMAIN}>"}]}],
                )
            for _ in range(rng.randint(1, 4)):
                tenant.ual_record(
                    start + timedelta(minutes=rng.randint(1, 480)), upn, "Send", ip=ip,
                    ClientInfoString="Client=MSExchangeRPC", MailboxOwnerUPN=upn, LogonType=0,
                    Item={"Subject": rng.choice(["Patient schedule", "Re: supplies order", "Lunch Friday?", "Lab results ready"])},
                )
            if rng.random() < 0.5:
                tenant.ual_record(
                    start + timedelta(minutes=rng.randint(1, 480)), upn, "FileAccessed", workload="SharePoint",
                    record_type=6, ip=ip, UserAgent=WINDOWS_CHROME,
                    SiteUrl=f"https://northwind.sharepoint.example/sites/clinic/", SourceFileName="schedule.xlsx",
                )

    # A harmless rule that looks like the attacker's: same cmdlet, different intent.
    rule_owner = f"{USERS[1][0]}@{DOMAIN}"
    tenant.ual_record(
        START + timedelta(days=2, hours=15), rule_owner, "New-InboxRule", record_type=1, ip=OFFICE_IP,
        ClientInfoString="Client=OWA", ObjectId=f"{rule_owner}\\Newsletters",
        Parameters=[
            {"Name": "Name", "Value": "Newsletters"},
            {"Name": "From", "Value": "news@dental-supplies.example"},
            {"Name": "MoveToFolder", "Value": "Newsletters"},
            {"Name": "StopProcessingRules", "Value": "False"},
        ],
        label="benign_control",
    )
    # Routine directory activity, including a genuine MFA registration from the
    # office: the same audit event an attacker produces, from a familiar place.
    newcomer = f"{USERS[7][0]}@{DOMAIN}"
    admin = f"{USERS[0][0]}@{DOMAIN}"
    tenant.audit_record(
        START + timedelta(days=1, hours=14, minutes=5), "User registered security info", "UserManagement",
        actor=newcomer, ip=OFFICE_IP, service="Authentication Methods",
        targets=[{"id": tenant.new_id(), "type": "User", "displayName": newcomer, "userPrincipalName": newcomer}],
        additional={"User-Agent": WINDOWS_CHROME, "Method": "Microsoft Authenticator"},
        label="benign_control",
    )
    for day in (1, 4, 9):
        member = f"{rng.choice(USERS)[0]}@{DOMAIN}"
        tenant.audit_record(
            START + timedelta(days=day, hours=15, minutes=rng.randint(0, 59)), "Add member to group", "GroupManagement",
            actor=admin, ip=OFFICE_IP,
            targets=[{"id": tenant.new_id(), "type": "User", "userPrincipalName": member},
                     {"id": tenant.new_id(), "type": "Group", "displayName": "Front Desk"}],
        )
    return {"profiles": profiles, "traveller": traveller}


# ---------------------------------------------------------------- attackers


def _aitm(tenant: Tenant, victim: str) -> dict[str, Any]:
    """Adversary-in-the-middle phishing: stolen session, hidden rule, fraud email."""
    ip = "192.0.2.10"
    ua = "axios/1.7.7"
    t0 = START + timedelta(days=9, hours=2, minutes=13)  # 21:13 Toronto, after hours
    session = tenant.new_id()
    first = tenant.signin(
        t0, victim, ip, ua, app="OfficeHome", auth_requirement="multiFactorAuthentication",
        mfa_method="Previously satisfied", session_id=session, label="malicious",
    )
    tenant.ual_record(
        t0, victim, "UserLoggedIn", workload="AzureActiveDirectory", record_type=15, ip=ip,
        ExtendedProperties=[{"Name": "UserAgent", "Value": ua}], label="malicious",
    )
    for minutes in (4, 31, 95):
        tenant.signin(
            t0 + timedelta(minutes=minutes), victim, ip, ua, interactive=False,
            auth_requirement="multiFactorAuthentication", mfa_method="Previously satisfied",
            session_id=session, label="malicious",
        )
    rule = tenant.ual_record(
        t0 + timedelta(minutes=7), victim, "New-InboxRule", record_type=1, ip=ip, ClientInfoString="Client=OWA",
        ObjectId=f"{victim}\\.",
        Parameters=[
            {"Name": "Name", "Value": "."},
            {"Name": "SubjectOrBodyContainsWords", "Value": "invoice;payment;wire;bank"},
            {"Name": "MoveToFolder", "Value": "RSS Feeds"},
            {"Name": "MarkAsRead", "Value": "True"},
            {"Name": "StopProcessingRules", "Value": "True"},
        ],
        label="malicious",
    )
    for offset in range(18):
        tenant.ual_record(
            t0 + timedelta(minutes=9, seconds=20 * offset), victim, "MailItemsAccessed", record_type=50, ip=ip,
            ClientInfoString="Client=OWA", MailboxOwnerUPN=victim, LogonType=0,
            OperationProperties=[{"Name": "MailAccessType", "Value": "Bind"}],
            Folders=[{"Path": "\\Inbox", "FolderItems": [{"InternetMessageId": f"<{tenant.new_id()}@{DOMAIN}>"}]}],
            label="malicious",
        )
    sends = [
        tenant.ual_record(
            t0 + timedelta(minutes=40 + 3 * n), victim, "Send", ip=ip, ClientInfoString="Client=OWA",
            MailboxOwnerUPN=victim, LogonType=0, Item={"Subject": "Updated banking details for outstanding invoice"},
            label="malicious",
        )
        for n in range(3)
    ]
    return {
        "technique": "Adversary-in-the-middle session theft",
        "first_malicious_signin": first,
        "attacker_ips": [ip],
        "mfa_bypass": "stolen session token (MFA previously satisfied)",
        "persistence": [{"type": "inbox_rule", "record_id": rule, "detail": "move invoice/payment mail to RSS Feeds"}],
        "actions": [{"type": "fraud_email", "record_ids": sends}],
        "start": _iso(t0),
    }


def _mfa_fatigue(tenant: Tenant, victim: str) -> dict[str, Any]:
    """Password spray success followed by push bombing, new MFA method, forwarding."""
    ip = "192.0.2.44"
    t0 = START + timedelta(days=10, hours=7, minutes=2)  # 02:02 Toronto
    for n in range(9):
        tenant.signin(
            t0 + timedelta(minutes=n * 2), victim, ip, WINDOWS_CHROME, app="OfficeHome",
            error=500121 if n else 50074, auth_requirement="multiFactorAuthentication", label="malicious",
        )
    first = tenant.signin(
        t0 + timedelta(minutes=19), victim, ip, WINDOWS_CHROME, app="OfficeHome",
        auth_requirement="multiFactorAuthentication", mfa_method="Mobile app notification", label="malicious",
    )
    method = tenant.audit_record(
        t0 + timedelta(minutes=26), "User registered security info", "UserManagement", actor=victim, ip=ip,
        service="Authentication Methods",
        targets=[{"id": tenant.new_id(), "type": "User", "displayName": victim, "userPrincipalName": victim}],
        additional={"User-Agent": WINDOWS_CHROME, "Method": "Microsoft Authenticator"},
        label="malicious",
    )
    forward = tenant.ual_record(
        t0 + timedelta(minutes=33), victim, "Set-Mailbox", record_type=1, ip=ip, ClientInfoString="Client=OWA",
        ObjectId=victim,
        Parameters=[
            {"Name": "Identity", "Value": victim},
            {"Name": "ForwardingSmtpAddress", "Value": "smtp:records-archive@mailbox.example"},
            {"Name": "DeliverToMailboxAndForward", "Value": "True"},
        ],
        label="malicious",
    )
    return {
        "technique": "MFA fatigue (push bombing)",
        "first_malicious_signin": first,
        "attacker_ips": [ip],
        "mfa_bypass": "user approved a push after repeated prompts",
        "persistence": [
            {"type": "mfa_method_added", "record_id": method, "detail": "Microsoft Authenticator registered"},
            {"type": "external_forwarding", "record_id": forward, "detail": "records-archive@mailbox.example"},
        ],
        "actions": [],
        "start": _iso(t0),
    }


def _oauth_consent(tenant: Tenant, victim: str) -> dict[str, Any]:
    """Illicit consent grant: no attacker sign-in, mail read through an app."""
    app_name = "Mail Sync Pro"
    app_id = "6c5f1e2a-0000-4000-8000-00000000a99e"
    ip = "192.0.2.77"
    t0 = START + timedelta(days=8, hours=16, minutes=40)  # 11:40 Toronto, user clicks a link at work
    consent = tenant.audit_record(
        t0, "Consent to application", "ApplicationManagement", actor=victim, ip=OFFICE_IP,
        targets=[
            {
                "id": tenant.new_id(),
                "type": "ServicePrincipal",
                "displayName": app_name,
                "modifiedProperties": [
                    {"displayName": "ConsentContext.IsAdminConsent", "oldValue": None, "newValue": "\"False\""},
                    {"displayName": "ConsentAction.Permissions", "oldValue": None,
                     "newValue": "\"Scope: Mail.Read Mail.Send offline_access User.Read\""},
                    {"displayName": "TargetId.ServicePrincipalNames", "oldValue": None, "newValue": f"\"{app_id}\""},
                ],
            }
        ],
        additional={"User-Agent": WINDOWS_CHROME, "AppId": app_id},
        label="malicious",
    )
    reads = []
    for offset in range(25):
        reads.append(
            tenant.ual_record(
                t0 + timedelta(hours=3, minutes=offset), victim, "MailItemsAccessed", record_type=50, ip=ip,
                ClientInfoString="Client=REST;Client=RESTSystem;", MailboxOwnerUPN=victim, LogonType=0,
                AppId=app_id, ClientAppId=app_id,
                OperationProperties=[{"Name": "MailAccessType", "Value": "Bind"}],
                Folders=[{"Path": "\\Inbox", "FolderItems": [{"InternetMessageId": f"<{tenant.new_id()}@{DOMAIN}>"}]}],
                label="malicious",
            )
        )
    return {
        "technique": "Illicit OAuth consent grant",
        "first_malicious_signin": None,
        "attacker_ips": [ip],
        "mfa_bypass": "not needed: delegated app token",
        "persistence": [{"type": "oauth_consent", "record_id": consent, "detail": f"{app_name} granted Mail.Read Mail.Send"}],
        "actions": [{"type": "mail_collection", "record_ids": reads}],
        "start": _iso(t0),
    }


# ----------------------------------------------------------- v4 scenarios


def _v2_lookalikes(tenant: Tenant, victim: str) -> None:
    """Benign events that share a cmdlet or log shape with the v4 attacks."""
    rng = tenant.rng
    admin = f"{USERS[0][0]}@{DOMAIN}"
    partner_sharer = next(f"{h}@{DOMAIN}" for h, _ in USERS[1:] if f"{h}@{DOMAIN}" != victim)
    # The IT admin signs in to Azure CLI with a device code, from the office.
    tenant.signin(
        START + timedelta(days=3, hours=15, minutes=rng.randint(0, 50)), admin, OFFICE_IP, WINDOWS_CHROME,
        app="Microsoft Azure CLI", auth_requirement="multiFactorAuthentication", mfa_method="Mobile app notification",
        auth_protocol="deviceCode", label="benign_control",
    )
    # Scheduled certificate rollover on the scheduling integration.
    tenant.audit_record(
        START + timedelta(days=5, hours=16), "Update application – Certificates and secrets management",
        "ApplicationManagement", actor=admin, ip=OFFICE_IP,
        targets=[{"id": tenant.new_id(), "type": "Application", "displayName": "Clinic Scheduling Connector"}],
        label="benign_control",
    )
    # A role change the admin made from the office.
    tenant.audit_record(
        START + timedelta(days=6, hours=14), "Add member to role", "RoleManagement", actor=admin, ip=OFFICE_IP,
        targets=[{"id": tenant.new_id(), "type": "User", "userPrincipalName": f"{USERS[2][0]}@{DOMAIN}"},
                 {"id": tenant.new_id(), "type": "Role", "displayName": "Helpdesk Administrator"}],
        label="benign_control",
    )
    # One file shared with the lab partner from the office.
    tenant.ual_record(
        START + timedelta(days=4, hours=17), partner_sharer, "SharingInvitationCreated", workload="SharePoint",
        record_type=14, ip=OFFICE_IP, UserAgent=WINDOWS_CHROME, TargetUserOrGroupName="orders@lab-partner.example",
        SiteUrl="https://northwind.sharepoint.example/sites/clinic/", SourceFileName="lab-orders.xlsx",
        label="benign_control",
    )
    # Two people mistype their password in the same morning at the office.
    for handle, _ in USERS[1:3]:
        tenant.signin(
            START + timedelta(days=2, hours=13, minutes=rng.randint(0, 20)), f"{handle}@{DOMAIN}", OFFICE_IP,
            WINDOWS_CHROME, app="Microsoft Office", error=50126, label="benign_control",
        )


def _device_code(tenant: Tenant, victim: str) -> dict[str, Any]:
    """Device code phishing: the victim enters the attacker's code, mail is read and files are shared out."""
    _v2_lookalikes(tenant, victim)
    ip = "192.0.2.91"
    t0 = START + timedelta(days=8, hours=18, minutes=22)  # 13:22 Toronto, a "Teams meeting invite" lure
    session = tenant.new_id()
    first = tenant.signin(
        t0, victim, ip, WINDOWS_CHROME, app="Microsoft Authentication Broker",
        auth_requirement="multiFactorAuthentication", mfa_method="Mobile app notification",
        session_id=session, auth_protocol="deviceCode", label="malicious",
    )
    for minutes in (3, 47):
        tenant.signin(
            t0 + timedelta(minutes=minutes), victim, ip, WINDOWS_CHROME, interactive=False,
            auth_requirement="multiFactorAuthentication", mfa_method="Previously satisfied",
            session_id=session, label="malicious",
        )
    reads = [
        tenant.ual_record(
            t0 + timedelta(minutes=6, seconds=25 * n), victim, "MailItemsAccessed", record_type=50, ip=ip,
            ClientInfoString="Client=REST;Client=RESTSystem;", MailboxOwnerUPN=victim, LogonType=0,
            OperationProperties=[{"Name": "MailAccessType", "Value": "Bind"}],
            Folders=[{"Path": "\\Inbox", "FolderItems": [{"InternetMessageId": f"<{tenant.new_id()}@{DOMAIN}>"}]}],
            label="malicious",
        )
        for n in range(22)
    ]
    shares = [
        tenant.ual_record(
            t0 + timedelta(minutes=30 + 2 * n), victim, "AnonymousLinkCreated", workload="OneDrive", record_type=14, ip=ip,
            UserAgent=WINDOWS_CHROME, SiteUrl=f"https://northwind-my.sharepoint.example/personal/{victim.split('@')[0]}/",
            SourceFileName=name, label="malicious",
        )
        for n, name in enumerate(["W-9 vendors.pdf", "Payroll Nov.xlsx", "Bank details.docx", "Patient billing.xlsx", "Contracts.zip"])
    ]
    return {
        "technique": "Device code phishing",
        "first_malicious_signin": first,
        "attacker_ips": [ip],
        "mfa_bypass": "the user completed MFA for the attacker's device code",
        "persistence": [],
        "actions": [{"type": "mail_collection", "record_ids": reads}, {"type": "anonymous_sharing", "record_ids": shares}],
        "start": _iso(t0),
    }


def _spray(tenant: Tenant, victim: str) -> dict[str, Any]:
    """Password spray across the tenant; one account without MFA falls and sends invoice fraud."""
    _v2_lookalikes(tenant, victim)
    ip = "192.0.2.120"
    t0 = START + timedelta(days=9, hours=8, minutes=5)  # 03:05 Toronto
    others = [f"{h}@{DOMAIN}" for h, _ in USERS if f"{h}@{DOMAIN}" != victim]
    for n, upn in enumerate(others):
        tenant.signin(t0 + timedelta(minutes=4 * n), upn, ip, WINDOWS_CHROME, app="OfficeHome", error=50126, label="malicious")
    tenant.signin(t0 + timedelta(minutes=4 * len(others)), victim, ip, WINDOWS_CHROME, app="OfficeHome", error=50126,
                  label="malicious")
    first = tenant.signin(
        t0 + timedelta(hours=2, minutes=11), victim, ip, WINDOWS_CHROME, app="OfficeHome", label="malicious",
    )
    sends = [
        tenant.ual_record(
            t0 + timedelta(hours=2, minutes=25 + 4 * n), victim, "Send", ip=ip, ClientInfoString="Client=OWA",
            MailboxOwnerUPN=victim, LogonType=0, Item={"Subject": "Overdue invoice: new remittance account"},
            label="malicious",
        )
        for n in range(4)
    ]
    return {
        "technique": "Password spray",
        "first_malicious_signin": first,
        "attacker_ips": [ip],
        "mfa_bypass": "single-factor sign-in: the account had no MFA requirement",
        "persistence": [],
        "actions": [{"type": "fraud_email", "record_ids": sends}],
        "start": _iso(t0),
    }


def _app_persistence(tenant: Tenant, victim: str) -> dict[str, Any]:
    """Stolen session, then a secret added to an app the victim owns, and a role grant."""
    _v2_lookalikes(tenant, victim)
    ip = "192.0.2.150"
    ua = "python-requests/2.32.3"
    t0 = START + timedelta(days=10, hours=4, minutes=48)  # 23:48 Toronto
    session = tenant.new_id()
    first = tenant.signin(
        t0, victim, ip, ua, app="OfficeHome", auth_requirement="multiFactorAuthentication",
        mfa_method="Previously satisfied", session_id=session, label="malicious",
    )
    secret = tenant.audit_record(
        t0 + timedelta(minutes=12), "Add service principal credentials", "ApplicationManagement", actor=victim, ip=ip,
        targets=[{"id": tenant.new_id(), "type": "ServicePrincipal", "displayName": "Clinic Scheduling Connector"}],
        additional={"User-Agent": ua}, label="malicious",
    )
    owner = tenant.audit_record(
        t0 + timedelta(minutes=15), "Add owner to application", "ApplicationManagement", actor=victim, ip=ip,
        targets=[{"id": tenant.new_id(), "type": "Application", "displayName": "Clinic Scheduling Connector"},
                 {"id": tenant.new_id(), "type": "User", "userPrincipalName": victim}],
        additional={"User-Agent": ua}, label="malicious",
    )
    return {
        "technique": "App credential persistence",
        "first_malicious_signin": first,
        "attacker_ips": [ip],
        "mfa_bypass": "stolen session token (MFA previously satisfied)",
        "persistence": [
            {"type": "app_credential_added", "record_id": secret, "detail": "secret added to Clinic Scheduling Connector"},
            {"type": "app_owner_added", "record_id": owner, "detail": "attacker-controlled account made app owner"},
        ],
        "actions": [],
        "start": _iso(t0),
    }


def _aitm_spread(tenant: Tenant, victim: str) -> dict[str, Any]:
    """AiTM on one account, then internal phishing lands a second account behind a residential proxy.

    The second account looks almost normal: a browser user agent, a non-hosting
    IP and MFA satisfied by the stolen session. Only the shared proxy ties it to
    the first account, which is what the blast-radius pivot is for.
    """
    _v2_lookalikes(tenant, victim)
    first_attack = _aitm(tenant, victim)
    proxy = "203.0.113.77"
    t0 = START + timedelta(days=9, hours=3, minutes=5)
    lure = [
        tenant.ual_record(
            t0 + timedelta(minutes=2 * n), victim, "Send", ip=proxy, ClientInfoString="Client=OWA",
            MailboxOwnerUPN=victim, LogonType=0, Item={"Subject": "Shared with you: Q4 bonus schedule"}, label="malicious",
        )
        for n in range(3)
    ]
    candidates = [f"{h}@{DOMAIN}" for h, _ in USERS if f"{h}@{DOMAIN}" not in (victim, f"{USERS[3][0]}@{DOMAIN}")]
    second = tenant.rng.choice(candidates)
    t1 = START + timedelta(days=11, hours=15, minutes=40)
    session = tenant.new_id()
    entry = tenant.signin(
        t1, second, proxy, WINDOWS_CHROME, app="OfficeHome", auth_requirement="multiFactorAuthentication",
        mfa_method="Previously satisfied", session_id=session, label="malicious",
    )
    rule = tenant.ual_record(
        t1 + timedelta(minutes=6), second, "New-InboxRule", record_type=1, ip=proxy, ClientInfoString="Client=OWA",
        ObjectId=f"{second}\\..",
        Parameters=[
            {"Name": "Name", "Value": ".."},
            {"Name": "SubjectOrBodyContainsWords", "Value": "invoice;payment;bank"},
            {"Name": "MoveToFolder", "Value": "Conversation History"},
            {"Name": "MarkAsRead", "Value": "True"},
        ],
        label="malicious",
    )
    first_attack["technique"] = "Adversary-in-the-middle session theft spreading by internal phishing"
    first_attack["attacker_ips"] = first_attack["attacker_ips"] + [proxy]
    first_attack["actions"] = first_attack["actions"] + [{"type": "internal_phishing", "record_ids": lure}]
    first_attack["additional_victims"] = [{
        "user": second, "first_malicious_signin": entry, "attacker_ips": [proxy],
        "persistence": [{"type": "inbox_rule", "record_id": rule, "detail": "hide payment mail in Conversation History"}],
    }]
    return first_attack


DORMANT_NAMES = [".", "..", "Clean up", "RSS sync", "a", "Inbox update", "Mail filter"]
DORMANT_TARGETS = ["ap-remittance@ledger-mail.example", "invoices.northwind@freemail.example",
                   "billing-records@mailbox-relay.example"]


def _dormant_rule(tenant: Tenant, victim: str) -> dict[str, Any]:
    """A rule the attacker left months ago: nothing in the logs, only the mailbox shows it.

    Audit retention is 90 to 180 days, so a compromise in the spring leaves
    nothing in an autumn export except the rule that is still forwarding mail.
    """
    rng = tenant.rng
    rule_id = str(rng.getrandbits(63))
    target = rng.choice(DORMANT_TARGETS)
    plant = {
        "owner": victim, "Name": rng.choice(DORMANT_NAMES), "RuleIdentity": rule_id,
        "SubjectOrBodyContainsWords": rng.choice(["invoice;payment;remittance", "wire;bank;payment", "invoice;ACH;statement"]),
        "ForwardTo": target, "MoveToFolder": rng.choice(["RSS Feeds", "Conversation History", "Archive"]),
        "MarkAsRead": "True", "StopProcessingRules": "True",
    }
    tenant.malicious.setdefault("mailbox_state", []).append(rule_id)
    return {
        "technique": "Inbox rule planted before the log window",
        "attacker_ips": [],
        "persistence": [{"type": "inbox_rule", "record_id": rule_id, "detail": f"forward payment mail to {target}"}],
        "planted_rules": [plant],
        "start": None,
    }


def _okta_push(tenant: Tenant, victim: str) -> dict[str, Any]:
    """Okta is the identity provider: push bombing at Okta, then a federated session into the mailbox."""
    ip = "192.0.2.120"
    agent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Safari/605.1.15"
    t0 = START + timedelta(days=9, hours=tenant.rng.randint(4, 9), minutes=tenant.rng.randint(0, 59))
    first = tenant.signin(t0, victim, ip, agent, app="OfficeHome", auth_requirement="multiFactorAuthentication",
                          mfa_method="Federated MFA", label="malicious")
    rule = tenant.ual_record(
        t0 + timedelta(minutes=12), victim, "New-InboxRule", record_type=1, ip=ip, ClientInfoString="Client=OWA",
        ObjectId=f"{victim}\\..", Parameters=[{"Name": "Name", "Value": ".."}, {"Name": "SubjectOrBodyContainsWords",
                                                                               "Value": "invoice;payment;wire"},
                                              {"Name": "MoveToFolder", "Value": "RSS Subscriptions"},
                                              {"Name": "MarkAsRead", "Value": "True"}],
        label="malicious")
    forward = tenant.ual_record(
        t0 + timedelta(minutes=18), victim, "Set-Mailbox", record_type=1, ip=ip, ClientInfoString="Client=OWA",
        ObjectId=victim, Parameters=[{"Name": "Identity", "Value": victim},
                                     {"Name": "ForwardingSmtpAddress", "Value": "smtp:ap-desk@remit-pay.example"},
                                     {"Name": "DeliverToMailboxAndForward", "Value": "True"}],
        label="malicious")
    return {
        "technique": "Okta push fatigue, then a federated Microsoft 365 session",
        "first_malicious_signin": first,
        "federated_signins": [first],
        "attacker_ips": [ip],
        "okta": {"denied_pushes": tenant.rng.randint(5, 12),
                 "factor": tenant.rng.choice([None, "OKTA_VERIFY_PUSH", "SMS", "GOOGLE_OTP"])},
        "persistence": [{"type": "inbox_rule", "record_id": rule, "detail": "hides payment mail"},
                        {"type": "external_forwarding", "record_id": forward, "detail": "ap-desk@remit-pay.example"}],
        "actions": [],
        "start": _iso(t0),
    }


LOOKALIKES = ["lab-partnres.example", "lab-partners-billing.example", "1ab-partners.example", "lab-partners.co",
              "labpartners.example", "lab-partners-payments.example", "xn--lb-partners-yij.example"]


def _vendor_fraud(tenant: Tenant, victim: str) -> dict[str, Any]:
    """No mailbox is taken: an outside crew registers a domain imitating a supplier and asks for a bank change."""
    t0 = START + timedelta(days=tenant.rng.randint(5, 10), hours=tenant.rng.randint(13, 21), minutes=tenant.rng.randint(0, 59))
    return {
        "technique": "vendor impersonation from a lookalike domain",
        "no_account_compromise": True,
        "attacker_ips": [],
        "lookalike": {"domain": LOOKALIKES[0], "imitates": "lab-partners.example", "target": victim, "start": _iso(t0),
                      "replies": tenant.rng.randint(1, 2)},
        "persistence": [],
        "actions": [],
        "start": _iso(t0),
    }

DRS = ("Device Registration Service", "01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9")


def _device_registration(tenant: Tenant, victim: str) -> dict[str, Any]:
    """Device code phish, a rogue device registered with the stolen token, the victim's MFA swapped, token replay."""
    ip, replay_ip = "192.0.2.201", "192.0.2.202"
    t0 = START + timedelta(days=6, hours=15, minutes=10)  # 10:10 Toronto, a "shared document" lure
    session = tenant.new_id()
    first = tenant.signin(
        t0, victim, ip, WINDOWS_CHROME, app="Microsoft Authentication Broker",
        auth_requirement="multiFactorAuthentication", mfa_method="Mobile app notification",
        session_id=session, auth_protocol="deviceCode", label="malicious",
    )
    tenant.signin(
        t0 + timedelta(minutes=4), victim, ip, "node", app="Microsoft Authentication Broker", interactive=False,
        auth_requirement="multiFactorAuthentication", mfa_method="Previously satisfied", session_id=session,
        resource=DRS, label="malicious",
    )
    device = "DESKTOP-" + "".join(tenant.rng.choice("0123456789ABCDEF") for _ in range(8))
    device_id = tenant.new_id()
    registered = tenant.audit_record(
        t0 + timedelta(minutes=6), "Register device", "Device", actor=victim, ip=ip, service="Device Registration Service",
        targets=[{"id": device_id, "type": "Device", "displayName": device}],
        additional={"Device OS": "Windows", "Device Trust Type": "Workplace", "User-Agent": "node"}, label="malicious",
    )
    tenant.audit_record(
        t0 + timedelta(minutes=6, seconds=30), "Add registered owner to device", "Device", actor=victim, ip=ip,
        targets=[{"id": device_id, "type": "Device", "displayName": device},
                 {"id": tenant.new_id(), "type": "User", "userPrincipalName": victim}],
        label="malicious",
    )
    removed = tenant.audit_record(
        t0 + timedelta(minutes=19), "User deleted security info", "UserManagement", actor=victim, ip=ip,
        service="Authentication Methods", targets=[{"id": tenant.new_id(), "type": "User", "userPrincipalName": victim}],
        additional={"Method": "Microsoft Authenticator"}, label="malicious",
    )
    added = tenant.audit_record(
        t0 + timedelta(minutes=23), "User registered security info", "UserManagement", actor=victim, ip=ip,
        service="Authentication Methods", targets=[{"id": tenant.new_id(), "type": "User", "userPrincipalName": victim}],
        additional={"Method": "Microsoft Authenticator - iPhone 13"}, label="malicious",
    )
    replay = tenant.new_id()
    for minutes in (95, 140, 260):
        tenant.signin(
            t0 + timedelta(minutes=minutes), victim, replay_ip, "node", app="Microsoft Office", interactive=False,
            auth_requirement="multiFactorAuthentication", mfa_method="Previously satisfied", device_id=device_id,
            session_id=replay, label="malicious",
        )
    reads = [
        tenant.ual_record(
            t0 + timedelta(minutes=97, seconds=30 * n), victim, "MailItemsAccessed", record_type=50, ip=replay_ip,
            ClientInfoString="Client=REST;Client=RESTSystem;", MailboxOwnerUPN=victim, LogonType=0,
            OperationProperties=[{"Name": "MailAccessType", "Value": "Bind"}],
            Folders=[{"Path": "\\Inbox", "FolderItems": [{"InternetMessageId": f"<{tenant.new_id()}@{DOMAIN}>"}]}],
            label="malicious",
        )
        for n in range(15)
    ]
    return {
        "technique": "Device code phishing with rogue device registration",
        "first_malicious_signin": first,
        "attacker_ips": [ip, replay_ip],
        "mfa_bypass": "the user completed MFA for the attacker's device code",
        "persistence": [
            {"type": "device_registered", "record_id": registered, "detail": f"rogue device {device}"},
            {"type": "mfa_swap", "record_id": added, "detail": "victim's authenticator removed, attacker's iPhone 13 added",
             "related": [removed]},
        ],
        "actions": [{"type": "mail_collection", "record_ids": reads}],
        "start": _iso(t0),
    }


def _mailflow_backdoor(tenant: Tenant, victim: str) -> dict[str, Any]:
    """An admin's stolen session builds tenant-level backdoors: an admin account, a connector, a BCC rule, audit off."""
    ip = "192.0.2.210"
    ua = "python-requests/2.32.3"
    t0 = START + timedelta(days=10, hours=6, minutes=2)  # 01:02 Toronto
    first = tenant.signin(
        t0, victim, ip, ua, app="OfficeHome", auth_requirement="multiFactorAuthentication",
        mfa_method="Previously satisfied", session_id=tenant.new_id(), label="malicious",
    )
    backdoor = f"svc-mailsync@{DOMAIN}"
    created = tenant.audit_record(
        t0 + timedelta(minutes=9), "Add user", "UserManagement", actor=victim, ip=ip,
        targets=[{"id": tenant.new_id(), "type": "User", "userPrincipalName": backdoor}],
        additional={"User-Agent": ua}, label="malicious",
    )
    role = tenant.audit_record(
        t0 + timedelta(minutes=13), "Add member to role", "RoleManagement", actor=victim, ip=ip,
        targets=[{"id": tenant.new_id(), "type": "User", "userPrincipalName": backdoor,
                  "modifiedProperties": [{"displayName": "Role.DisplayName", "oldValue": None,
                                          "newValue": "\"Global Administrator\""}]}],
        additional={"User-Agent": ua}, label="malicious",
    )
    relay = "mailhub-relay.example"
    connector = tenant.ual_record(
        t0 + timedelta(minutes=31), victim, "New-InboundConnector", record_type=1, ip=ip,
        ObjectId="Partner Relay",
        Parameters=[{"Name": "Name", "Value": "Partner Relay"}, {"Name": "ConnectorType", "Value": "Partner"},
                    {"Name": "SenderDomains", "Value": relay}, {"Name": "RequireTls", "Value": "False"}],
        label="malicious",
    )
    rule = tenant.ual_record(
        t0 + timedelta(minutes=36), victim, "New-TransportRule", record_type=1, ip=ip, ObjectId="Compliance archive",
        Parameters=[{"Name": "Name", "Value": "Compliance archive"},
                    {"Name": "SubjectOrBodyContainsWords", "Value": "invoice;payment;remittance;wire"},
                    {"Name": "BlindCopyTo", "Value": f"archive@{relay}"}],
        label="malicious",
    )
    audit_off = tenant.ual_record(
        t0 + timedelta(minutes=44), victim, "Set-AdminAuditLogConfig", record_type=1, ip=ip, ObjectId="Admin Audit Log Settings",
        Parameters=[{"Name": "UnifiedAuditLogIngestionEnabled", "Value": "False"}],
        label="malicious",
    )
    return {
        "technique": "Tenant-level mail-flow backdoor",
        "first_malicious_signin": first,
        "attacker_ips": [ip],
        "mfa_bypass": "stolen session token (MFA previously satisfied)",
        "persistence": [
            {"type": "backdoor_admin", "record_id": role, "detail": f"{backdoor} made Global Administrator",
             "related": [created]},
            {"type": "inbound_connector", "record_id": connector, "detail": f"connector trusting {relay}"},
            {"type": "transport_rule", "record_id": rule, "detail": f"payment mail blind-copied to archive@{relay}"},
        ],
        "actions": [{"type": "audit_disabled", "record_ids": [audit_off]}],
        "start": _iso(t0),
    }


GRAPH_RESOURCE = ("Microsoft Graph", "00000003-0000-0000-c000-000000000000")
AZURE_MANAGEMENT = ("Windows Azure Service Management API", "797f4846-ba00-4fd7-ba43-dac1f8f63013")
SAFARI_MAC = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) "
              "Version/18.1 Safari/605.1.15")


def _consentfix(tenant: Tenant, victim: str) -> dict[str, Any]:
    """ConsentFix: the victim signs in to the Azure CLI on Microsoft's own page and pastes the link into a phish."""
    ip = "192.0.2.220"
    tool_ua = "azsdk-python-identity/1.19.0 Python/3.12.7 (Linux-6.8.0-x86_64-with-glibc2.39)"
    t0 = START + timedelta(days=5, hours=15, minutes=40)  # 10:40 Toronto, at the office: a "verify you're human" page
    session = tenant.new_id()
    # The victim's own sign-in, from their own desk and browser, MFA included. Nothing about it looks wrong.
    first = tenant.signin(
        t0, victim, OFFICE_IP, WINDOWS_CHROME, app="Microsoft Azure CLI", auth_requirement="multiFactorAuthentication",
        mfa_method="Mobile app notification", session_id=session, resource=AZURE_MANAGEMENT, event_type="interactiveUser",
        label="malicious",
    )
    # The attacker redeems the pasted authorization code and keeps refreshing the token from their own server.
    for minutes in (3, 48, 170, 410, 900):
        tenant.signin(
            t0 + timedelta(minutes=minutes), victim, ip, tool_ua, app="Microsoft Azure CLI", interactive=False,
            auth_requirement="multiFactorAuthentication", mfa_method="Previously satisfied", session_id=session,
            resource=GRAPH_RESOURCE, event_type="nonInteractiveUser", label="malicious",
        )
    cli = "04b07795-8ddb-461a-bbee-02f9e1bf7b46"
    reads = [
        tenant.ual_record(
            t0 + timedelta(minutes=5, seconds=25 * n), victim, "MailItemsAccessed", record_type=50, ip=ip,
            ClientInfoString="Client=REST;Client=RESTSystem;", MailboxOwnerUPN=victim, LogonType=0, AppId=cli,
            OperationProperties=[{"Name": "MailAccessType", "Value": "Bind"}],
            Folders=[{"Path": "\\Inbox", "FolderItems": [{"InternetMessageId": f"<{tenant.new_id()}@{DOMAIN}>"}]}],
            label="malicious",
        )
        for n in range(22)
    ]
    sends = [
        tenant.ual_record(
            t0 + timedelta(minutes=175 + 4 * n), victim, "Send", ip=ip, ClientInfoString="Client=REST;Client=RESTSystem;",
            MailboxOwnerUPN=victim, LogonType=0, AppId=cli,
            Item={"Subject": "RE: Q4 supplier payment - updated remittance account"}, label="malicious",
        )
        for n in range(2)
    ]
    return {
        "technique": "ConsentFix: Azure CLI sign-in link pasted into a phishing page",
        "first_malicious_signin": first,
        "attacker_ips": [ip],
        "mfa_bypass": "the user completed MFA for a Microsoft first-party app; the attacker redeemed the authorization "
                      "code from the pasted link, and first-party apps show no consent prompt",
        "persistence": [{"type": "refresh_token", "record_id": first,
                         "detail": "Azure CLI refresh token keeps working after a password reset until sessions are revoked"}],
        "actions": [{"type": "mail_collection", "record_ids": reads}, {"type": "fraud_email", "record_ids": sends}],
        "start": _iso(t0),
    }


def _consentfix_controls(tenant: Tenant, developer: str) -> None:
    """The look-alike: an engineer who really uses the Azure CLI every working day, from the office."""
    for day in range(DAYS):
        date = START + timedelta(days=day)
        if date.weekday() >= 5:
            continue
        when = date + timedelta(hours=15, minutes=tenant.rng.randint(0, 50))
        session = tenant.new_id()
        tenant.signin(when, developer, OFFICE_IP, WINDOWS_CHROME, app="Microsoft Azure CLI",
                      auth_requirement="multiFactorAuthentication", mfa_method="Previously satisfied", session_id=session,
                      resource=AZURE_MANAGEMENT, event_type="interactiveUser", label="benign_control")
        tenant.signin(when + timedelta(hours=2), developer, OFFICE_IP, "AZURECLI/2.67.0 (PIP)", app="Microsoft Azure CLI",
                      interactive=False, auth_requirement="multiFactorAuthentication", mfa_method="Previously satisfied",
                      session_id=session, resource=AZURE_MANAGEMENT, event_type="nonInteractiveUser",
                      label="benign_control")


HELPDESK_TENANT = "nw-itsupport.example"
VENDOR_TENANT = "harbor-dental-supply.example"


def _teams_chat(tenant: Tenant, when: datetime, sender: tuple[str, str], recipient: tuple[str, str], *,
                foreign_domain: str | None, label: str | None) -> str:
    """A one-to-one Teams chat as the Unified Audit Log records it, then the opening message."""
    thread = f"19:{tenant.new_id().replace('-', '')}@unq.gbl.spaces"
    participants = {
        "HasForeignTenantUsers": foreign_domain is not None, "HasGuestUsers": False, "HasOtherGuestUsers": False,
        "HasUnauthenticatedUsers": False,
        "ParticipatingDomains": sorted({DOMAIN} | ({foreign_domain} if foreign_domain else set())),
    }
    members = [{"DisplayName": sender[1], "Role": 1, "UPN": sender[0]},
               {"DisplayName": recipient[1], "Role": 1, "UPN": recipient[0]}]
    common = {"workload": "MicrosoftTeams", "record_type": 25, "label": label, "ChatThreadId": thread,
              "CommunicationType": "OneOnOne", "Members": members, "ParticipantInfo": participants}
    created = tenant.ual_record(when, sender[0], "ChatCreated", **common)
    tenant.ual_record(when + timedelta(seconds=40), sender[0], "MessageSent", **common)
    return created


def _helpdesk_vishing(tenant: Tenant, victim: str) -> dict[str, Any]:
    """A fake help desk opens Teams chats from its own tenant, then calls the real help desk pretending to be the victim."""
    ip = "203.0.113.120"
    names = dict((f"{handle}@{DOMAIN}", name) for handle, name in USERS)
    others = [upn for upn in sorted(names) if upn != victim]
    admin = others[0]  # the tenant's help desk technician, at the office, doing their job
    targets = [victim] + [upn for upn in others[1:] if upn != f"{USERS[3][0]}@{DOMAIN}"][:2]
    fake = (f"it.helpdesk@{HELPDESK_TENANT}", "IT Help Desk")
    t0 = START + timedelta(days=8, hours=14, minutes=5)  # 09:05 Toronto, after a night of spam sign-ups
    chats = [_teams_chat(tenant, t0 + timedelta(minutes=3 * n), fake, (upn, names[upn]), foreign_domain=HELPDESK_TENANT,
                         label="malicious") for n, upn in enumerate(targets)]
    tenant.ual_record(t0 + timedelta(minutes=6), victim, "MessageSent", workload="MicrosoftTeams", record_type=25,
                      ip=OFFICE_IP, CommunicationType="OneOnOne",
                      Members=[{"DisplayName": fake[1], "Role": 1, "UPN": fake[0]},
                               {"DisplayName": names[victim], "Role": 1, "UPN": victim}],
                      ParticipantInfo={"HasForeignTenantUsers": True, "HasGuestUsers": False, "HasOtherGuestUsers": False,
                                       "HasUnauthenticatedUsers": False,
                                       "ParticipatingDomains": sorted({DOMAIN, HELPDESK_TENANT})},
                      label="malicious")
    # Then the call to the real help desk, as the victim: "new phone, locked out, can you reset me?"
    t1 = t0 + timedelta(minutes=41)
    target = [{"id": tenant.new_id(), "type": "User", "userPrincipalName": victim}]
    reset = tenant.audit_record(t1, "Reset user password", "UserManagement", actor=admin, ip=OFFICE_IP, targets=target,
                                label="malicious")
    cleared = tenant.audit_record(t1 + timedelta(minutes=2), "Admin deleted security info", "UserManagement", actor=admin,
                                  ip=OFFICE_IP, service="Authentication Methods", targets=target,
                                  additional={"Method": "Microsoft Authenticator"}, label="malicious")
    t2 = t1 + timedelta(minutes=19)
    first = tenant.signin(t2, victim, ip, SAFARI_MAC, app="OfficeHome", session_id=tenant.new_id(),
                          event_type="interactiveUser", label="malicious")
    registered = tenant.audit_record(
        t2 + timedelta(minutes=3), "User registered security info", "UserManagement", actor=victim, ip=ip,
        service="Authentication Methods", targets=target, additional={"Method": "Microsoft Authenticator - Pixel 8"},
        label="malicious",
    )
    rule = tenant.ual_record(
        t2 + timedelta(minutes=11), victim, "New-InboxRule", record_type=1, ip=ip, ClientInfoString="Client=OWA",
        ObjectId=f"{victim}\\Supplier updates",
        Parameters=[{"Name": "Name", "Value": "Supplier updates"},
                    {"Name": "SubjectOrBodyContainsWords", "Value": "invoice;payment;remittance;bank details"},
                    {"Name": "MoveToFolder", "Value": "Conversation History"}, {"Name": "MarkAsRead", "Value": "True"}],
        label="malicious",
    )
    reads = [
        tenant.ual_record(
            t2 + timedelta(minutes=14, seconds=30 * n), victim, "MailItemsAccessed", record_type=50, ip=ip,
            ClientInfoString="Client=OWA", MailboxOwnerUPN=victim, LogonType=0,
            OperationProperties=[{"Name": "MailAccessType", "Value": "Bind"}],
            Folders=[{"Path": "\\Inbox", "FolderItems": [{"InternetMessageId": f"<{tenant.new_id()}@{DOMAIN}>"}]}],
            label="malicious",
        )
        for n in range(14)
    ]
    # Look-alikes: a supplier's real Teams chat from another tenant, and the internal help desk's own chat.
    vendor_contact = next(upn for upn in others[1:] if upn not in targets)
    _teams_chat(tenant, START + timedelta(days=3, hours=16), (f"orders@{VENDOR_TENANT}", "Harbor Dental Supply - Orders"),
                (vendor_contact, names[vendor_contact]), foreign_domain=VENDOR_TENANT, label="benign_control")
    _teams_chat(tenant, START + timedelta(days=4, hours=15), (admin, "IT Help Desk"), (vendor_contact, names[vendor_contact]),
                foreign_domain=None, label="benign_control")
    return {
        "technique": "Help desk social engineering after a fake IT support Teams chat",
        "first_malicious_signin": first,
        "attacker_ips": [ip],
        "mfa_bypass": "the tenant's own help desk reset the password and removed the user's MFA for the caller",
        "persistence": [
            {"type": "mfa_method", "record_id": registered, "detail": "attacker's Pixel 8 registered as the user's MFA",
             "related": [reset, cleared]},
            {"type": "inbox_rule", "record_id": rule, "detail": "invoice and payment mail moved to Conversation History"},
        ],
        "actions": [{"type": "mail_collection", "record_ids": reads}],
        "lure": {"channel": "Microsoft Teams", "from": fake[0], "chats": chats, "targets": targets},
        "start": _iso(t0),
    }


ATTACKS = {
    "aitm": _aitm, "mfa_fatigue": _mfa_fatigue, "oauth_consent": _oauth_consent,
    "device_code": _device_code, "spray": _spray, "app_persistence": _app_persistence, "aitm_spread": _aitm_spread,
    "dormant_rule": _dormant_rule, "okta_push": _okta_push, "okta_clean": lambda tenant, victim: None,
    "vendor_fraud": _vendor_fraud, "device_registration": _device_registration, "mailflow_backdoor": _mailflow_backdoor,
    "consentfix": _consentfix, "helpdesk_vishing": _helpdesk_vishing,
}


# ------------------------------------------------------------------ output


def generate(scenario: str, seed: int, out: Path, ual_format: str = "json", endpoint: str | None = None,
             randomize: bool = False, message_trace: bool = False, snapshot: bool = False,
             web: bool = False, noise: bool = False, evasive: bool = False, posture: bool = False) -> dict[str, Any]:
    """Write ``out/evidence/...`` and ``out/ground_truth.json``; return the truth.

    ``randomize`` redraws the attacker's infrastructure, tooling, timing and
    naming from a separate random stream (see ``casezero.synth.variants``).
    ``noise`` adds the benign mess of a real tenant (see ``casezero.synth.noise``).
    ``posture`` writes the tenant's security settings beside the logs (see ``casezero.synth.posture``).
    """
    if scenario not in SCENARIOS:
        raise ValueError(f"Unknown scenario {scenario!r}; choose from {', '.join(SCENARIOS)}.")
    if scenario in V7_SCENARIOS:
        from casezero.synth import google

        return google.generate(scenario, seed, out, randomize=randomize)
    if ual_format not in {"json", "csv"}:
        raise ValueError("ual_format must be 'json' or 'csv'.")

    tenant = Tenant(rng=random.Random(f"{scenario}:{seed}"))
    context = _benign_tenant(tenant)
    victims = [upn for upn in context["profiles"] if upn != context["traveller"]]
    victim = tenant.rng.choice(victims)

    from casezero.synth import late2026

    attack = {**ATTACKS, **late2026.ATTACKS}[scenario](tenant, victim) if scenario not in ("clean",) else None
    ip_context = IP_CONTEXT if scenario in V1_SCENARIOS else ALL_IP_CONTEXT
    if scenario in V11_SCENARIOS:
        ip_context = {**ALL_IP_CONTEXT, **V11_IP_CONTEXT}
    if scenario in V16_SCENARIOS:
        ip_context = {**ALL_IP_CONTEXT, **V16_IP_CONTEXT}
    if scenario in late2026.ATTACKS:
        ip_context = {**ALL_IP_CONTEXT, **late2026.V24_IP_CONTEXT}
    if scenario == "consentfix":
        _consentfix_controls(tenant, next(upn for upn in sorted(context["profiles"]) if upn != victim))
    if randomize and attack:
        from casezero.synth.variants import randomize as redraw

        known = {**ALL_IP_CONTEXT, **V11_IP_CONTEXT, **V16_IP_CONTEXT, **late2026.V24_IP_CONTEXT}
        ip_context = {**ip_context, **redraw(tenant, attack, known, random.Random(f"variant:{scenario}:{seed}"))}
    if evasive and attack and not attack.get("no_account_compromise"):
        from casezero.synth.variants import evade

        attack["victim"] = victim
        ip_context = {**ip_context, **evade(tenant, attack, ip_context, random.Random(f"evasive:{scenario}:{seed}"))}
        attack.pop("victim")
    noisy = None
    if noise:
        from casezero.synth import noise as noisegen

        noisy = noisegen.add(tenant, context, victim, random.Random(f"noise:{scenario}:{seed}"))
        ip_context = {**ip_context, **noisegen.NOISE_IP_CONTEXT}
    for records, key in ((tenant.signins, "createdDateTime"), (tenant.audit, "activityDateTime"), (tenant.ual, "CreationTime")):
        records.sort(key=lambda record, key=key: (record[key], record.get("id", record.get("Id"))))

    evidence = out / "evidence"
    for folder in ("SignInLogs", "AuditLogs", "UnifiedAuditLog"):
        (evidence / folder).mkdir(parents=True, exist_ok=True)
    _write_json(evidence / "SignInLogs" / "SignInLogs.json", tenant.signins)
    _write_json(evidence / "AuditLogs" / "AuditLogs.json", tenant.audit)
    if tenant.graph:
        tenant.graph.sort(key=lambda record: (record["TimeGenerated"], record["RequestId"]))
        (evidence / "GraphActivity").mkdir(exist_ok=True)
        _write_json(evidence / "GraphActivity" / "MicrosoftGraphActivityLogs.json", tenant.graph)
    if ual_format == "json":
        _write_json(evidence / "UnifiedAuditLog" / "UAL.json", tenant.ual)
    else:
        (evidence / "UnifiedAuditLog" / "UAL.csv").write_text(_purview_csv(tenant.ual), encoding="utf-8-sig", newline="")

    truth = {
        "generator": "case-zero-synth/v1",
        "scenario": scenario,
        "seed": seed,
        "tenant_domain": DOMAIN,
        "window": {"start": _iso(START), "end": _iso(START + timedelta(days=DAYS))},
        "compromised": attack is not None and not attack.get("no_account_compromise"),
        "victim": (attack.pop("account", None) or victim) if attack and not attack.get("no_account_compromise") else None,
        "attack": attack,
        "malicious_record_ids": tenant.malicious,
        "benign_control_record_ids": tenant.benign_controls,
        "counts": {"entra_signin": len(tenant.signins), "entra_audit": len(tenant.audit), "ual": len(tenant.ual)},
        "ip_context": ip_context,
    }
    if tenant.graph:
        truth["counts"]["graph_activity"] = len(tenant.graph)
    if noisy:
        truth["noise"] = noisy
    if randomize and attack and attack.get("lookalike"):
        attack["lookalike"]["domain"] = random.Random(f"variant:{scenario}:{seed}").choice(LOOKALIKES)
        attack["variant"] = {"ip_map": {}, "lookalike": attack["lookalike"]["domain"]}
    browsing = None
    if web:
        from casezero.synth import web as webgen

        users = sorted(f"{handle}@{DOMAIN}" for handle, _ in USERS)
        browsing = webgen.build(tenant.signins, truth, users, context["traveller"], DOMAIN,
                                random.Random(f"web:{scenario}:{seed}"))
        written = webgen.write(browsing, users, truth["victim"], evidence, random.Random(f"web-form:{scenario}:{seed}"))
        truth["web"] = {"form": written["form"], "collected": written["collected"], "lure": written["lure"]}
        truth["malicious_record_ids"] = {**truth["malicious_record_ids"], "web": written["malicious"]}
        truth["benign_control_record_ids"] = {**truth["benign_control_record_ids"], "web": written["benign_controls"]}
    if message_trace or scenario in FRAUD_SCENARIOS:
        from casezero.synth import trace

        users = sorted(f"{handle}@{DOMAIN}" for handle, _ in USERS)
        rows, attacker_mail = trace.build(tenant.ual, truth, users, DOMAIN, random.Random(f"trace:{scenario}:{seed}"))
        if browsing and browsing["trace_rows"]:
            rows = rows + browsing["trace_rows"]
        trace.write(rows, evidence)
        truth["message_trace"] = {"rows": len(rows), "attacker_mail": attacker_mail}
        truth["counts"]["message_trace"] = len(rows)
    if snapshot or (attack and attack.get("planted_rules")):
        from casezero.synth import snapshot as config

        users = sorted(f"{handle}@{DOMAIN}" for handle, _ in USERS)
        rules, mailboxes = config.build(tenant.ual, users, DOMAIN, random.Random(f"snapshot:{scenario}:{seed}"),
                                        planted=(attack or {}).get("planted_rules"))
        config.write(rules, mailboxes, evidence)
        truth["mailbox_snapshot"] = {"rules": len(rules), "mailboxes": len(mailboxes)}
        truth["counts"]["mailbox_state"] = len(rules) + len(mailboxes)
    if scenario in OKTA_SCENARIOS:
        from casezero.synth import okta

        log = okta.build(tenant.signins, attack, ip_context, random.Random(f"okta:{scenario}:{seed}"))
        okta.write(log, evidence)
        truth["malicious_record_ids"] = {**truth["malicious_record_ids"], "okta": log.malicious}
        truth["benign_control_record_ids"] = {**truth["benign_control_record_ids"], "okta": log.benign_controls}
        truth["counts"]["okta"] = len(log.records)
    if posture:
        from casezero.synth import posture as settings

        truth["configuration"] = settings.write(scenario, evidence)
    if endpoint:
        from casezero.synth.endpoint import write_timeline

        truth["endpoint"] = write_timeline(endpoint, seed, evidence)
    _write_json(out / "ground_truth.json", truth)
    return truth


def _write_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _purview_csv(records: list[dict[str, Any]]) -> str:
    """Render AuditData records the way a Purview audit search export does."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(["RecordId", "CreationDate", "RecordType", "Operation", "UserId", "AuditData", "AssociatedAdminUnits"])
    for record in records:
        writer.writerow(
            [
                record["Id"],
                record["CreationTime"] + ".0000000Z",
                record["RecordType"],
                record["Operation"],
                record["UserId"],
                json.dumps(record, separators=(",", ":")),
                "",
            ]
        )
    return buffer.getvalue()
