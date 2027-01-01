"""Hunting queries that carry a case past the edges of its export.

The export covers a window, but the attacker's infrastructure, tooling and
rules may show up before it, after it, in other tenants' tooling or in
tables the export never had. For every case this writes ready-to-run
queries for Microsoft Defender XDR advanced hunting, Microsoft Sentinel and
the Purview audit log (``Search-UnifiedAuditLog``).

Queries are built only from structured indicators. Every value is checked
(IPs must parse, the rest must be printable and short) and quoted for the
target language: KQL verbatim strings (``@'...'`` with ``'`` doubled) and
PowerShell single-quoted strings (``'`` doubled). Nothing from a log is ever
pasted into a query as code.
"""

from __future__ import annotations

import ipaddress
from typing import Any

from casezero.safe_text import INVISIBLE, terminal

SERIOUS = ("high", "medium")
MAX_VALUES = 50
MAX_LEN = 256
DEFENDER_DAYS = 30  # advanced hunting keeps 30 days
SENTINEL_DAYS = 90
PURVIEW_DAYS = 180  # Audit Standard retention


def _clean(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    # A value with control or invisible characters never goes into a query: a direction override inside a
    # query makes it read differently from what runs.
    if not text or len(text) > MAX_LEN or any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in text) \
            or INVISIBLE.search(text):
        return None
    return text


def _ip(value: Any) -> str | None:
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None


def kql(value: str) -> str:
    return "@'" + value.replace("'", "''") + "'"


def ps(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _kql_list(values: list[str]) -> str:
    return "(" + ", ".join(kql(v) for v in values) + ")"


def _ps_list(values: list[str]) -> str:
    return ",".join(ps(v) for v in values)


def indicators(case: dict[str, Any]) -> dict[str, list[str]]:
    """The structured indicators a case gives, cleaned and de-duplicated."""
    serious = [f for f in case["findings"] if f["severity"] in SERIOUS]
    confirmed = [a for a in case["accounts"] if a["verdict"] in ("confirmed", "likely") and a["user"]
                 and not a["user"].startswith(("host:", "app:"))]
    raw: dict[str, set[str]] = {key: set() for key in ("ips", "users", "user_agents", "rule_names", "forward_to",
                                                         "app_ids", "subjects")}
    raw["ips"].update(case.get("blast_radius", {}).get("indicators", {}).get("ips", []))
    raw["app_ids"].update(case.get("blast_radius", {}).get("indicators", {}).get("oauth_app_ids", []))
    for account in confirmed:
        raw["users"].add(account["user"])
        raw["ips"].update(account["attacker_ips"])
    for f in serious:
        facts = f["facts"]
        if f["detection"] == "signin.scripted_client" and facts.get("user_agent"):
            raw["user_agents"].add(facts["user_agent"])
        if f["detection"] in ("mailbox.suspicious_inbox_rule", "mailbox.rule_in_place") and facts.get("rule_name"):
            raw["rule_names"].add(facts["rule_name"])
        for address in facts.get("forward_targets") or [facts.get("forward_to")]:
            if address:
                raw["forward_to"].add(str(address).lower().removeprefix("smtp:"))
        if facts.get("app_id"):
            raw["app_ids"].add(facts["app_id"])
        raw["subjects"].update(facts.get("payment_subjects") or [])
    cleaned = {key: sorted({v for v in (_clean(x) for x in values) if v})[:MAX_VALUES] for key, values in raw.items()}
    cleaned["ips"] = sorted({v for v in (_ip(x) for x in raw["ips"]) if v})[:MAX_VALUES]
    return cleaned


def queries(case: dict[str, Any]) -> list[dict[str, str]]:
    ind = indicators(case)
    out: list[dict[str, str]] = []

    def add(platform: str, title: str, why: str, text: str) -> None:
        out.append({"platform": platform, "title": title, "why": why, "query": text.strip() + "\n"})

    platforms = case.get("coverage", {}).get("platforms") or ["microsoft365"]
    if "google" in platforms:
        _google(ind, add)
    if "okta" in platforms:
        _okta(ind, add)
    if "microsoft365" not in platforms:
        return out
    ips, users, uas = ind["ips"], ind["users"], ind["user_agents"]
    tells = ind["rule_names"] + ind["forward_to"]
    if ips:
        add("Defender XDR", "Every sign-in from the attacker's addresses",
            "Finds accounts and times the export didn't cover, in every tenant you run it in.", f"""
let AttackerIPs = pack_array{_kql_list(ips)};
EntraIdSignInEvents
| where Timestamp > ago({DEFENDER_DAYS}d) and IPAddress in (AttackerIPs)
| summarize Signins = count(), Succeeded = countif(ErrorCode == 0), First = min(Timestamp), Last = max(Timestamp),
    Apps = make_set(Application, 10), Agents = make_set(UserAgent, 5) by AccountUpn, IPAddress
| order by First asc""")
        add("Defender XDR", "Cloud activity from the attacker's addresses",
            "Mailbox, SharePoint and admin actions from the same infrastructure.", f"""
let AttackerIPs = pack_array{_kql_list(ips)};
CloudAppEvents
| where Timestamp > ago({DEFENDER_DAYS}d) and IPAddress in (AttackerIPs)
| summarize Actions = count(), First = min(Timestamp), Last = max(Timestamp), Types = make_set(ActionType, 25)
    by AccountDisplayName, AccountObjectId, IPAddress, Application
| order by First asc""")
        add("Sentinel", "Interactive and token sign-ins from the attacker's addresses",
            "Reaches as far back as your workspace keeps sign-in logs.", f"""
let AttackerIPs = pack_array{_kql_list(ips)};
union isfuzzy=true SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago({SENTINEL_DAYS}d) and IPAddress in (AttackerIPs)
| summarize Signins = count(), Succeeded = countif(ResultType == "0"), First = min(TimeGenerated), Last = max(TimeGenerated),
    Apps = make_set(AppDisplayName, 10) by UserPrincipalName, IPAddress, Type
| order by First asc""")
        add("Sentinel", "Office 365 activity from the attacker's addresses", "Exchange, SharePoint and Teams operations.", f"""
let AttackerIPs = pack_array{_kql_list(ips)};
OfficeActivity
| where TimeGenerated > ago({SENTINEL_DAYS}d) and ClientIP has_any (AttackerIPs)
| summarize Operations = count(), First = min(TimeGenerated), Last = max(TimeGenerated), Ops = make_set(Operation, 25)
    by UserId, ClientIP, OfficeWorkload
| order by First asc""")
        add("Purview", "Audit log records from the attacker's addresses",
            "Runs in Exchange Online PowerShell; reaches the full audit retention.", f"""
Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-{PURVIEW_DAYS}) -EndDate (Get-Date) `
  -IPAddresses {_ps_list(ips)} -ResultSize 5000 -SessionCommand ReturnLarge |
  Select-Object CreationDate, UserIds, Operations, AuditData |
  Export-Csv .\\hunt-attacker-ips.csv -NoTypeInformation""")
    if uas:
        add("Defender XDR", "Sign-ins with the phishing kit's user agent",
            "The same kit often hits other users from fresh addresses.", f"""
let KitAgents = pack_array{_kql_list(uas)};
EntraIdSignInEvents
| where Timestamp > ago({DEFENDER_DAYS}d) and UserAgent in (KitAgents)
| summarize Signins = count(), IPs = make_set(IPAddress, 25), First = min(Timestamp) by AccountUpn
| order by First asc""")
        add("Sentinel", "Sign-ins with the phishing kit's user agent", "Same kit, other users or addresses.", f"""
let KitAgents = pack_array{_kql_list(uas)};
union isfuzzy=true SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago({SENTINEL_DAYS}d) and UserAgent in (KitAgents)
| summarize Signins = count(), IPs = make_set(IPAddress, 25), First = min(TimeGenerated) by UserPrincipalName
| order by First asc""")
    if tells:
        add("Defender XDR", "The attacker's rule names and forwarding addresses in other mailboxes",
            "BEC crews reuse the same rule name and drop box across victims.", f"""
let Tells = pack_array{_kql_list(tells)};
CloudAppEvents
| where Timestamp > ago({DEFENDER_DAYS}d)
| where ActionType in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules", "Set-Mailbox")
| where RawEventData has_any (Tells)
| project Timestamp, ActionType, AccountDisplayName, IPAddress, RawEventData
| order by Timestamp asc""")
        add("Sentinel", "The attacker's rule names and forwarding addresses in other mailboxes", "Same rule or drop box elsewhere.", f"""
let Tells = pack_array{_kql_list(tells)};
OfficeActivity
| where TimeGenerated > ago({SENTINEL_DAYS}d)
| where Operation in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules", "Set-Mailbox")
| where Parameters has_any (Tells)
| project TimeGenerated, Operation, UserId, ClientIP, Parameters
| order by TimeGenerated asc""")
        add("Purview", "Every mailbox that has the same rule or forwarding now",
            "Configuration, not logs: finds copies older than any audit retention.", f"""
$tells = @({_ps_list(tells)})
Get-ExoMailbox -ResultSize Unlimited | ForEach-Object {{
  $mbx = $_.UserPrincipalName
  Get-InboxRule -Mailbox $mbx -ErrorAction SilentlyContinue | Where-Object {{
    $rule = $_; $tells | Where-Object {{ $rule.Name -eq $_ -or "$($rule.ForwardTo)$($rule.RedirectTo)" -like "*$_*" }}
  }} | Select-Object @{{n='Mailbox';e={{$mbx}}}}, Name, ForwardTo, RedirectTo, MoveToFolder
}} | Export-Csv .\\hunt-rules.csv -NoTypeInformation""")
    if users:
        subjects = ind["subjects"]
        subject_filter = f"\n| where Subject has_any (pack_array{_kql_list(subjects)})" if subjects else ""
        add("Defender XDR", "Mail the compromised accounts sent, past the trace window",
            "Recipients to warn beyond the message trace you exported.", f"""
let Compromised = pack_array{_kql_list(users)};
EmailEvents
| where Timestamp > ago({DEFENDER_DAYS}d) and SenderFromAddress in~ (Compromised){subject_filter}
| summarize Messages = count(), Subjects = make_set(Subject, 10), First = min(Timestamp)
    by SenderFromAddress, RecipientEmailAddress, DeliveryAction
| order by First asc""")
        add("Purview", "Everything the compromised accounts did across the full retention",
            "The attacker may have been in earlier than this export starts.", f"""
Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-{PURVIEW_DAYS}) -EndDate (Get-Date) `
  -UserIds {_ps_list(users)} -ResultSize 5000 -SessionCommand ReturnLarge |
  Select-Object CreationDate, UserIds, Operations, AuditData |
  Export-Csv .\\hunt-compromised-users.csv -NoTypeInformation""")
    if ind["app_ids"]:
        add("Defender XDR", "Other users who consented to the same app", "An illicit app is usually sent to many people.", f"""
let Apps = pack_array{_kql_list(ind["app_ids"])};
CloudAppEvents
| where Timestamp > ago({DEFENDER_DAYS}d) and ActionType has "Consent to application"
| where RawEventData has_any (Apps)
| project Timestamp, AccountDisplayName, IPAddress, RawEventData
| order by Timestamp asc""")
        add("Sentinel", "Other users who consented to the same app", "Same app, other consents.", f"""
let Apps = pack_array{_kql_list(ind["app_ids"])};
AuditLogs
| where TimeGenerated > ago({SENTINEL_DAYS}d) and OperationName has "Consent to application"
| where TargetResources has_any (Apps)
| project TimeGenerated, InitiatedBy, TargetResources
| order by TimeGenerated asc""")
    return out


def markdown(case: dict[str, Any]) -> str:
    found = queries(case)
    domain = ", ".join(case["scope"]["tenant_domains"]) or "this tenant"
    lines = [f"# Hunting queries for {domain}", ""]
    if not found:
        lines.append("No attacker indicators in this case, so there is nothing to hunt for.")
        return "\n".join(lines) + "\n"
    intro = "Built from the case's structured indicators only."
    if any(q["platform"] != "Google Workspace" for q in found):
        intro += (" Defender XDR keeps 30 days of advanced hunting data, Sentinel keeps what your workspace retains, "
                  "and the Purview audit log keeps 180 days on Audit Standard. Run the Defender and Sentinel queries in "
                  "every tenant you manage: BEC crews reuse infrastructure.")
    if any(q["platform"] == "Google Workspace" for q in found):
        intro += (" The Google Workspace calls use the Reports API with the token `case-zero collect --platform google` "
                  "reads from CASEZERO_GOOGLE_TOKEN, and reach back about six months.")
    lines += [intro, ""]
    for q in found:
        language = {"Purview": "powershell", "Google Workspace": "sh", "Okta": "sh"}.get(q["platform"], "kusto")
        lines += [f"## {q['platform']}: {q['title']}", "", q["why"], "", f"```{language}", q["query"].rstrip(), "```", ""]
    return terminal("\n".join(lines))


GOOGLE_REPORTS = "https://admin.googleapis.com/admin/reports/v1/activity/users/all/applications"


def _google(ind: dict[str, list[str]], add) -> None:
    """Reports API calls for the same indicators, as curl commands with the collector's token variable."""
    from urllib.parse import quote

    def call(app: str, **query: str) -> str:
        params = "&".join(f"{key}={quote(value, safe='')}" for key, value in query.items())
        return (f'curl -s -H "Authorization: Bearer $CASEZERO_GOOGLE_TOKEN" \\\n  '
                f'"{GOOGLE_REPORTS}/{app}?{params}"')

    for ip in ind["ips"][:10]:
        add("Google Workspace", f"Logins and account changes from {ip}",
            "Every user the address touched, as far back as Google keeps activity.",
            call("login", actorIpAddress=ip) + "\n" + call("user_accounts", actorIpAddress=ip))
    for app_id in ind["app_ids"][:10]:
        add("Google Workspace", "Other users who authorized the same app", "An illicit app is usually sent to many people.",
            call("token", eventName="authorize", filters=f"client_id=={app_id}"))
    if ind["forward_to"] or ind["users"]:
        add("Google Workspace", "Out-of-domain forwarding turned on anywhere in the domain",
            "Attackers set the same forwarding on every account they take.",
            call("user_accounts", eventName="email_forwarding_out_of_domain"))


def _okta(ind: dict[str, list[str]], add) -> None:
    """System Log searches for the same indicators, run against the org with the collector's token variable."""
    from urllib.parse import quote

    def call(expression: str) -> str:
        return (f'curl -s -H "Authorization: SSWS $CASEZERO_OKTA_TOKEN" \\\n  '
                f'"https://<your-org>.okta.com/api/v1/logs?since=<90 days ago>&filter={quote(expression, safe="")}"')

    for ip in ind["ips"][:10]:
        add("Okta", f"Okta events from {ip}", "Every user the address touched at the identity provider.",
            call(f'client.ipAddress eq "{ip}"'))
    for user in [u for u in ind["users"] if not set(u) & set('"\\ ')][:10]:  # nothing that could end the filter string
        add("Okta", f"Push prompts, factors and sessions for {user}",
            "Push bombing and factor enrollment before the export starts.",
            call(f'actor.alternateId eq "{user}" and (eventType eq "user.mfa.okta_verify.deny_push" or eventType eq '
                 f'"user.mfa.factor.activate" or eventType eq "user.session.start")'))

