"""Scenarios for v23 and v24: a stolen session, payroll diversion, mass phishing, a leaked app secret, Direct Send.

These tenants carry the identifiers real exports have carried since 2025: a session ID and a token ID on every
sign-in, and the same pair inside ``AppAccessContext`` on what the session then did.
"""

from __future__ import annotations

import base64
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from casezero.synth.tenant import DAYS, DOMAIN, OFFICE_IP, OUTLOOK_IOS, SAFARI_MAC, START, Tenant, _iso

V24_IP_CONTEXT: dict[str, dict[str, Any]] = {
    "192.0.2.230": {"asn": 64530, "org": "Example Rented VPS", "country": "NL", "hosting": True},
    "203.0.113.150": {"asn": 64531, "org": "Example Residential Proxy Network", "country": "US", "hosting": False},
    "192.0.2.231": {"asn": 64532, "org": "Example Budget Hosting", "country": "RO", "hosting": True},
    "203.0.113.60": {"asn": 64533, "org": "Example Backup Vendor Cloud", "country": "CA", "hosting": True},
    "192.0.2.198": {"asn": 64534, "org": "Example Bulk Mail Host", "country": "US", "hosting": True},
}
BACKUP_APP = "Example Backup Connector"
GRAPH = ("Microsoft Graph", "00000003-0000-0000-c000-000000000000")


def _token(rng) -> str:
    return base64.urlsafe_b64encode(rng.getrandbits(128).to_bytes(16, "big")).decode().rstrip("=")


def _object_id(upn: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, upn))


def _modernize(tenant: Tenant) -> None:
    """Give the benign tenant today's identifiers: sessions, tokens and object IDs, and the links between logs."""
    latest: dict[tuple[str, str], list[tuple[str, str, str]]] = {}
    for record in sorted(tenant.signins, key=lambda r: (r["createdDateTime"], r["id"])):
        record["sessionId"], record["uniqueTokenIdentifier"] = record["uniqueTokenIdentifier"], _token(tenant.rng)
        record["userId"] = _object_id(record["userPrincipalName"])
        latest.setdefault((record["userPrincipalName"], record["ipAddress"]), []).append(
            (record["createdDateTime"], record["sessionId"], record["uniqueTokenIdentifier"]))
    for record in tenant.ual:
        earlier = [row for row in latest.get((record["UserId"], record.get("ClientIP")), []) if row[0] <= record["CreationTime"] + "Z"]
        if earlier:
            record["AppAccessContext"] = {"AADSessionId": earlier[-1][1], "UniqueTokenId": earlier[-1][2]}


def _signin(tenant: Tenant, when: datetime, upn: str, ip: str, ua: str, session: str, **options: Any) -> tuple[str, str]:
    """A sign-in with the modern identifiers. Returns its record ID and the token it minted."""
    record_id = tenant.signin(when, upn, ip, ua, session_id=_token(tenant.rng), **options)
    tenant.signins[-1]["sessionId"] = session
    tenant.signins[-1]["userId"] = _object_id(upn)
    return record_id, tenant.signins[-1]["uniqueTokenIdentifier"]


def _context(session: str, token: str) -> dict[str, Any]:
    return {"AppAccessContext": {"AADSessionId": session, "UniqueTokenId": token}}


def _graph(tenant: Tenant, when: datetime, ip: str, path: str, *, user: str | None = None, app: tuple[str, str] | None = None,
           session: str = "", token: str = "", method: str = "GET", ua: str = "", label: str | None = None) -> str:
    record_id = tenant.new_id()
    tenant.graph.append({
        "TimeGenerated": _iso(when), "RequestId": record_id, "RequestMethod": method,
        "RequestUri": f"https://graph.microsoft.com/v1.0{path}", "ResponseStatusCode": 200, "IPAddress": ip, "UserAgent": ua,
        "AppId": app[0] if app else "9199bf20-a13f-4107-85dc-02114787ef48",
        "UserId": _object_id(user) if user else "", "ServicePrincipalId": app[1] if app else "",
        "SessionId": session, "SignInActivityId": token, "ApiVersion": "v1.0",
    })
    tenant.malicious.setdefault("graph_activity", [])
    tenant.benign_controls.setdefault("graph_activity", [])
    tenant._label("graph_activity", record_id, label)
    return record_id


def _people(tenant: Tenant) -> list[str]:
    return sorted({r["userPrincipalName"] for r in tenant.signins if r.get("userPrincipalName")})


def _everyday_graph(tenant: Tenant, people: list[str]) -> None:
    """What Outlook on a phone does all day: small mail reads through Graph from the user's own address."""
    for record in [r for r in tenant.signins if r["userAgent"] == OUTLOOK_IOS and r["userPrincipalName"] in people]:
        when = datetime.fromisoformat(record["createdDateTime"].replace("Z", "+00:00"))
        for n in range(tenant.rng.randint(2, 5)):
            _graph(tenant, when + timedelta(minutes=n * 7), record["ipAddress"], "/me/mailFolders/inbox/messages?$top=25",
                   user=record["userPrincipalName"], session=record["sessionId"], token=record["uniqueTokenIdentifier"], ua=OUTLOOK_IOS)


def _reads(tenant: Tenant, start: datetime, victim: str, ip: str | None, count: int, link: dict[str, Any], client: str = "Client=OWA") -> list[str]:
    return [
        tenant.ual_record(
            start + timedelta(seconds=25 * n), victim, "MailItemsAccessed", record_type=50, ip=ip, ClientInfoString=client,
            MailboxOwnerUPN=victim, LogonType=0, OperationProperties=[{"Name": "MailAccessType", "Value": "Bind"}],
            Folders=[{"Path": "\\Inbox", "FolderItems": [{"InternetMessageId": f"<{tenant.new_id()}@{DOMAIN}>"}]}],
            label="malicious", **link)
        for n in range(count)
    ]


def _send(tenant: Tenant, when: datetime, victim: str, ip: str | None, subject: str, link: dict[str, Any]) -> str:
    return tenant.ual_record(when, victim, "Send", ip=ip, ClientInfoString="Client=OWA", MailboxOwnerUPN=victim, LogonType=0,
                             Item={"Subject": subject}, label="malicious", **link)


def _delete(tenant: Tenant, when: datetime, victim: str, ip: str | None, subjects: list[str], link: dict[str, Any],
            operation: str = "HardDelete") -> str:
    return tenant.ual_record(when, victim, operation, record_type=3, ip=ip, ClientInfoString="Client=OWA", MailboxOwnerUPN=victim,
                             LogonType=0, AffectedItems=[{"Subject": s, "ParentFolder": {"Path": "\\Inbox"}} for s in subjects],
                             label="malicious", **link)


def session_theft(tenant: Tenant, victim: str) -> dict[str, Any]:
    """Malware copies the browser's session cookie. The thief uses the victim's own session from a rented server and a
    proxy, and much of what they do carries no address in the audit log: only the token says who it was."""
    _modernize(tenant)
    people = _people(tenant)
    _everyday_graph(tenant, people)
    server, proxy = "192.0.2.230", "203.0.113.150"
    mornings = [r for r in tenant.signins if r["userPrincipalName"] == victim and r["ipAddress"] == OFFICE_IP and r["isInteractive"]
                and r["status"]["errorCode"] == 0 and r["createdDateTime"] >= _iso(START + timedelta(days=5))]
    if not mornings:  # a victim who never came to the office in the second week: give them one ordinary morning
        when = START + timedelta(days=9, hours=13, minutes=30)
        _signin(tenant, when, victim, OFFICE_IP, SAFARI_MAC, tenant.new_id(), app="OfficeHome")
        mornings = [tenant.signins[-1]]
    opened = mornings[len(mornings) // 2]
    session = opened["sessionId"]
    t0 = datetime.fromisoformat(opened["createdDateTime"].replace("Z", "+00:00")) + timedelta(minutes=tenant.rng.randint(55, 110))
    kit = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
    first, token = _signin(tenant, t0, victim, server, kit, session, app="OfficeHome", interactive=False,
                           auth_requirement="multiFactorAuthentication", mfa_method="Previously satisfied", label="malicious")
    link = _context(session, token)
    rule = tenant.ual_record(
        t0 + timedelta(minutes=6), victim, "New-InboxRule", record_type=1, ip=server, ClientInfoString="Client=OWA",
        ObjectId=f"{victim}\\..", Parameters=[{"Name": "Name", "Value": ".."},
                                               {"Name": "SubjectOrBodyContainsWords", "Value": "invoice;remittance;bank details"},
                                               {"Name": "MoveToFolder", "Value": "RSS Feeds"}, {"Name": "MarkAsRead", "Value": "True"}],
        label="malicious", **link)
    reads = _reads(tenant, t0 + timedelta(minutes=9), victim, None, 16, link, "Client=REST")
    for n in range(28):
        _graph(tenant, t0 + timedelta(minutes=12, seconds=14 * n), server, f"/me/messages/{_token(tenant.rng)}{_token(tenant.rng)}",
               user=victim, session=session, token=token, ua="python-requests/2.32.3", label="malicious")
    for n, what in enumerate(("/users", "/groups", "/users?$filter=department", "/directoryRoles", "/organization", "/groups?$top=999")):
        _graph(tenant, t0 + timedelta(minutes=21, seconds=20 * n), server, what, user=victim, session=session, token=token,
               ua="python-requests/2.32.3", label="malicious")
    _, token2 = _signin(tenant, t0 + timedelta(minutes=34), victim, proxy, kit, session, app="Office 365 Exchange Online",
                        interactive=False, auth_requirement="multiFactorAuthentication", mfa_method="Previously satisfied", label="malicious")
    link2 = _context(session, token2)
    files = [tenant.ual_record(t0 + timedelta(minutes=36, seconds=30 * n), victim, "FileDownloaded", workload="SharePoint", record_type=6,
                               ip=proxy, UserAgent=kit, SiteUrl="https://northwind.sharepoint.example/sites/finance/",
                               SourceFileName=f"remittance-{n}.pdf", label="malicious", **link2) for n in range(6)]
    sends = [_send(tenant, t0 + timedelta(minutes=48 + 4 * n), victim, None, "Updated banking details for outstanding invoice", link2)
             for n in range(2)]
    # The look-alike: a colleague's session follows their laptop from the office to home, same browser, same device.
    other = next(u for u in people if u != victim)
    day = START + timedelta(days=8, hours=14)
    laptop = next(r["deviceDetail"]["deviceId"] for r in tenant.signins if r["userPrincipalName"] == other and r["deviceDetail"]["deviceId"])
    roaming = tenant.new_id()
    for hours, ip in ((0, OFFICE_IP), (5, "203.0.113.50")):
        _signin(tenant, day + timedelta(hours=hours), other, ip, opened["userAgent"], roaming, app="Microsoft Office",
                device_id=laptop, interactive=not hours, label="benign_control")
    return {
        "technique": "Session cookie stolen by malware and replayed",
        "first_malicious_signin": first,
        "attacker_ips": [server, proxy],
        "mfa_bypass": "the victim's own signed-in session was copied, so no password or MFA prompt was needed",
        "persistence": [{"type": "inbox_rule", "record_id": rule, "detail": "invoice mail moved to RSS Feeds"}],
        "actions": [{"type": "mail_collection", "record_ids": reads}, {"type": "file_download", "record_ids": files},
                    {"type": "fraud_email", "record_ids": sends}],
        "stolen_session": session,
        "no_address_record_ids": reads + sends,
        "keep_time": True,
        "start": _iso(t0),
    }


def payroll_diversion(tenant: Tenant, victim: str) -> dict[str, Any]:
    """The payroll pirate: take the mailbox, hide the HR system's notices, ask payroll for a new bank account."""
    _modernize(tenant)
    ip = "192.0.2.230"
    t0 = START + timedelta(days=7, hours=tenant.rng.randint(14, 19), minutes=tenant.rng.randint(0, 59))  # a Monday, when these peak
    session = tenant.new_id()
    first, token = _signin(tenant, t0, victim, ip, SAFARI_MAC, session, app="OfficeHome", auth_requirement="multiFactorAuthentication",
                           mfa_method="Previously satisfied", label="malicious")
    link = _context(session, token)
    asked = []
    for n, names in enumerate((["Employee handbook.docx", "Payroll calendar 2026.xlsx"], ["Direct deposit form.pdf"],
                               ["Payroll contacts.xlsx", "HR org chart.pptx"])):
        asked.append(tenant.ual_record(
            t0 + timedelta(minutes=3 + 2 * n), victim, "CopilotInteraction", workload="Copilot", record_type=261, ip=ip,
            CopilotEventData={"AppHost": "M365App", "ThreadId": f"19:{_token(tenant.rng)}@thread.v2",
                              "Messages": [{"Id": str(1700000000000 + n), "isPrompt": True}],
                              "AccessedResources": [{"Action": "Read", "Name": name, "Type": name.rsplit(".", 1)[1],
                                                     "SiteUrl": f"https://northwind.sharepoint.example/sites/hr/{name}"} for name in names]},
            label="malicious", **link))
    rule = tenant.ual_record(
        t0 + timedelta(minutes=14), victim, "New-InboxRule", record_type=1, ip=ip, ClientInfoString="Client=OWA",
        ObjectId=f"{victim}\\....", Parameters=[{"Name": "Name", "Value": "...."},
                                                 {"Name": "FromAddressContainsWords", "Value": "@myworkday.example;workday"},
                                                 {"Name": "DeleteMessage", "Value": "True"}],
        label="malicious", **link)
    reads = _reads(tenant, t0 + timedelta(minutes=17), victim, ip, 12, link)
    subject = "Change to my direct deposit"
    sends = [_send(tenant, t0 + timedelta(minutes=31 + 46 * n), victim, ip, ("" if not n else "RE: ") + subject, link) for n in range(2)]
    hidden = [
        _delete(tenant, t0 + timedelta(minutes=33), victim, ip, [subject], link),
        _delete(tenant, t0 + timedelta(minutes=79), victim, ip, [f"RE: {subject}", "Automatic reply: " + subject], link),
        _delete(tenant, t0 + timedelta(minutes=151), victim, ip, ["Your payment elections were updated"], link, "SoftDelete"),
    ]
    # The look-alike: HR's own Copilot questions and payroll mail, from the office.
    for upn in _people(tenant)[:3]:
        if upn != victim:
            when = START + timedelta(days=4, hours=15, minutes=tenant.rng.randint(0, 59))
            tenant.ual_record(when, upn, "CopilotInteraction", workload="Copilot", record_type=261, ip=OFFICE_IP,
                              CopilotEventData={"AppHost": "Word", "AccessedResources": [{"Name": "Payroll calendar 2026.xlsx"}]},
                              label="benign_control")
            tenant.ual_record(when + timedelta(minutes=9), upn, "Send", ip=OFFICE_IP, ClientInfoString="Client=MSExchangeRPC",
                              MailboxOwnerUPN=upn, LogonType=0, Item={"Subject": "Payroll calendar for December"}, label="benign_control")
    return {
        "technique": "Payroll diversion after a stolen session",
        "first_malicious_signin": first,
        "attacker_ips": [ip],
        "mfa_bypass": "stolen session token (MFA previously satisfied)",
        "persistence": [{"type": "inbox_rule", "record_id": rule, "detail": "mail from the HR system deleted on arrival"}],
        "actions": [{"type": "copilot", "record_ids": asked}, {"type": "mail_collection", "record_ids": reads},
                    {"type": "payroll_request", "record_ids": sends}, {"type": "cover_up", "record_ids": hidden}],
        "start": _iso(t0),
    }


def mass_phish(tenant: Tenant, victim: str) -> dict[str, Any]:
    """One mailbox used to phish everyone it knows, with every bounce and worried reply deleted."""
    _modernize(tenant)
    ip = "192.0.2.230"
    t0 = START + timedelta(days=8, hours=tenant.rng.randint(13, 18), minutes=tenant.rng.randint(0, 59))
    session = tenant.new_id()
    first, token = _signin(tenant, t0, victim, ip, SAFARI_MAC, session, app="OfficeHome", auth_requirement="multiFactorAuthentication",
                           mfa_method="Previously satisfied", label="malicious")
    link = _context(session, token)
    rule = tenant.ual_record(
        t0 + timedelta(minutes=5), victim, "New-InboxRule", record_type=1, ip=ip, ClientInfoString="Client=OWA",
        ObjectId=f"{victim}\\x", Parameters=[{"Name": "Name", "Value": "x"}, {"Name": "DeleteMessage", "Value": "True"},
                                              {"Name": "MarkAsRead", "Value": "True"}],
        label="malicious", **link)
    subject = "NEW PROPOSAL - please review"
    sends = [_send(tenant, t0 + timedelta(minutes=22, seconds=40 * n), victim, ip, subject, link) for n in range(tenant.rng.randint(38, 60))]
    hidden = [
        _delete(tenant, t0 + timedelta(minutes=64), victim, ip, [f"Undeliverable: {subject}"] * 4 + [f"Automatic reply: {subject}"] * 3, link),
        _delete(tenant, t0 + timedelta(minutes=71), victim, ip, [subject] * 8, link),
        _delete(tenant, t0 + timedelta(minutes=118), victim, ip, [f"RE: {subject}"] * 2, link),
    ]
    # The look-alikes: the practice newsletter goes out from the office, and someone empties their junk.
    sender = next(u for u in _people(tenant) if u != victim)
    for n in range(26):
        tenant.ual_record(START + timedelta(days=3, hours=15, seconds=50 * n), sender, "Send", ip=OFFICE_IP, ClientInfoString="Client=MSExchangeRPC",
                          MailboxOwnerUPN=sender, LogonType=0, Item={"Subject": "Holiday opening hours"}, label="benign_control")
    tenant.ual_record(START + timedelta(days=3, hours=16), sender, "HardDelete", record_type=3, ip=OFFICE_IP, ClientInfoString="Client=MSExchangeRPC",
                      MailboxOwnerUPN=sender, LogonType=0, AffectedItems=[{"Subject": "Undeliverable: Holiday opening hours"}] * 5, label="benign_control")
    return {
        "technique": "Mass phishing from a stolen mailbox",
        "first_malicious_signin": first,
        "attacker_ips": [ip],
        "mfa_bypass": "stolen session token (MFA previously satisfied)",
        "persistence": [{"type": "inbox_rule", "record_id": rule, "detail": "every incoming message deleted and marked read"}],
        "actions": [{"type": "internal_phishing", "record_ids": sends}, {"type": "cover_up", "record_ids": hidden}],
        "start": _iso(t0),
    }


def app_secret(tenant: Tenant, victim: str) -> dict[str, Any]:
    """A backup vendor's app secret leaks. Someone signs in as the app and reads mailbox after mailbox. No user is involved."""
    _modernize(tenant)
    app_id, principal = str(uuid.uuid5(uuid.NAMESPACE_DNS, "backup-app")), str(uuid.uuid5(uuid.NAMESPACE_DNS, "backup-sp"))
    vendor, thief = "203.0.113.60", "192.0.2.231"
    people = _people(tenant)
    context = V24_IP_CONTEXT

    def signin(when: datetime, ip: str, label: str | None) -> str:
        record_id = tenant.new_id()
        tenant.signins.append({
            "id": record_id, "createdDateTime": _iso(when), "appDisplayName": BACKUP_APP, "appId": app_id, "servicePrincipalId": principal,
            "servicePrincipalName": BACKUP_APP, "ipAddress": ip, "signInEventTypes": ["servicePrincipal"], "resourceDisplayName": GRAPH[0],
            "resourceId": GRAPH[1], "status": {"errorCode": 0}, "location": {"city": None, "countryOrRegion": context[ip]["country"]},
            "autonomousSystemNumber": context[ip]["asn"], "correlationId": tenant.new_id(), "uniqueTokenIdentifier": _token(tenant.rng)})
        tenant._label("entra_signin", record_id, label)
        return record_id

    for day in range(DAYS):  # the vendor's nightly run
        when = START + timedelta(days=day, hours=3, minutes=tenant.rng.randint(0, 20))
        signin(when, vendor, None)
        for n, upn in enumerate(people):
            _graph(tenant, when + timedelta(minutes=1 + n), vendor, f"/users/{upn}/mailFolders/inbox/messages/delta",
                   app=(app_id, principal), ua="example-backup/7.2")
    t0 = START + timedelta(days=10, hours=tenant.rng.randint(0, 23), minutes=tenant.rng.randint(0, 59))
    first = signin(t0, thief, "malicious")
    signin(t0 + timedelta(minutes=58), thief, "malicious")
    targets = tenant.rng.sample(people, 5)
    calls = [
        _graph(tenant, t0 + timedelta(minutes=2 + 6 * n, seconds=9 * page), thief,
               f"/users/{upn}/messages?$search=invoice&$skip={page * 50}", app=(app_id, principal), ua="python-httpx/0.27.2", label="malicious")
        for n, upn in enumerate(targets) for page in range(8)
    ]
    return {
        "technique": "Leaked application secret used to read mailboxes",
        "account": f"app:{BACKUP_APP}",
        "first_malicious_signin": first,
        "attacker_ips": [thief],
        "mfa_bypass": "not needed: an application signs in with its own secret",
        "persistence": [],
        "actions": [{"type": "mail_collection", "record_ids": calls}],
        "mailboxes": sorted(targets),
        "start": _iso(t0),
    }


def direct_send(tenant: Tenant, victim: str) -> dict[str, Any]:
    """Nobody's account is taken: an outsider hands Microsoft 365 mail that claims to be from the recipient's own address."""
    t0 = START + timedelta(days=tenant.rng.randint(3, 9), hours=tenant.rng.randint(13, 20), minutes=tenant.rng.randint(0, 59))
    targets = tenant.rng.sample(_people(tenant), 5)
    return {
        "technique": "internal-looking mail through Direct Send",
        "no_account_compromise": True,
        "attacker_ips": [],
        "direct_send": {"from_ip": "192.0.2.198", "subject": "Voicemail from +1 416 555 0117 (0:42)", "targets": sorted(targets), "start": _iso(t0)},
        "persistence": [],
        "actions": [],
        "start": _iso(t0),
    }


ATTACKS = {"session_theft": session_theft, "payroll_diversion": payroll_diversion, "mass_phish": mass_phish,
           "app_secret": app_secret, "direct_send": direct_send}
