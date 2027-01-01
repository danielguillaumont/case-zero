"""Containment pack: reviewed, dry-run-first scripts a person runs after the verdict.

``case-zero contain <report folder>`` reads ``case.json`` and writes, for each
compromised account:

* ``contain-<account>.ps1`` for Microsoft 365. It saves the account's current
  state (inbox rules, forwarding, MFA methods, consent grants, mailbox
  permissions) to ``before.json``, then walks the steps. Without ``-Apply`` it
  changes nothing. With ``-Apply`` it acts only on the exact objects the case
  names: a rule by its exact name, forwarding only while it still points at the
  attacker's address, the consent grant of the named app for this user only.
  Anything broader (tenant policy, an admin consent, an MFA method whose
  identity the logs don't give) is printed as a manual step.
* ``checklist-<account>.md`` for Google Workspace, where there is no safe
  command line, and for every manual step.
* ``README.md`` and ``plan.json``: the plan in plain language and as data.

Case Zero never runs any of it. Values from the evidence are untrusted, so
every one goes into the script as a single-quoted PowerShell literal with
control characters removed.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from casezero import __version__
from casezero.safe_text import INVISIBLE, visible

ACTIVE = ("confirmed", "likely")
_CONTROL = re.compile(r"[\x00-\x1f\x7f  ]")
_GUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_SLUG = re.compile(r"[^a-z0-9._-]+")


def ps(value: Any) -> str:
    """A PowerShell single-quoted literal. Only the quote itself needs doubling."""
    text = _CONTROL.sub(" ", str(value if value is not None else ""))
    # PowerShell also treats the typographic single quotes as quote characters.
    for quote in ("'", "‘", "’", "‚", "‛"):
        text = text.replace(quote, quote * 2)
    return "'" + text + "'"


def text(value: Any) -> str:
    """Untrusted text for a comment or Markdown line: one line, no control characters."""
    return visible(_CONTROL.sub(" ", str(value if value is not None else ""))).replace("`", "'").strip()


def slug(user: str) -> str:
    return _SLUG.sub("_", user.lower()).strip("._") or "account"


def _google(case: dict[str, Any], user: str) -> bool:
    platforms = set(case.get("scope", {}).get("platforms") or [])
    detections = {f["detection"] for f in case["findings"] if f["user"] == user}
    return bool(detections) and all(d.startswith(("google.", "signin.")) for d in detections) and (
        any(d.startswith("google.") for d in detections) or platforms == {"google"})


def plan_account(case: dict[str, Any], account: dict[str, Any]) -> dict[str, Any]:
    user = account["user"]
    findings = [f for f in case["findings"] if f["user"] == user and f["severity"] in ("high", "medium")]
    by = {}
    for f in findings:
        by.setdefault(f["detection"], []).append(f)
    platform = "google" if _google(case, user) else "microsoft365"
    steps: list[dict[str, Any]] = []

    def add(key: str, title: str, why: str, mode: str, evidence: list[str], **params: Any) -> None:
        steps.append({"key": key, "title": title, "why": why, "mode": mode, "evidence": evidence[:10], **params})

    if platform == "google":
        add("google.cookies", "Reset sign-in cookies and the password", "A stolen session cookie survives a password change.",
            "manual", [], where=f"Admin console > Directory > Users > {user} > Security > Sign-in cookies > Reset; then Reset password")
        for f in by.get("google.forwarding_out_of_domain", []):
            add("google.forwarding", f"Turn off forwarding to {text(f['facts'].get('forward_to'))}",
                "Mail is copied out of the domain.", "manual", f["evidence"],
                where=f"Gmail settings for {user} > Forwarding and POP/IMAP > Disable forwarding; delete filters that forward")
        for f in by.get("google.oauth_mail_grant", []) + by.get("google.app_mail_access", []):
            add("google.token", f"Revoke the token of '{text(f['facts'].get('app'))}'",
                "The app reads mail without the password.", "manual", f["evidence"],
                where=f"Admin console > Directory > Users > {user} > Security > Connected applications; block client "
                      f"{text(f['facts'].get('client_id') or f['facts'].get('app_id'))} in Security > API controls")
        if "google.account_security_changed" in by:
            add("google.recovery", "Restore recovery email, phone and 2-step verification",
                "Changed recovery details let the attacker reset the password again.", "manual",
                by["google.account_security_changed"][0]["evidence"],
                where=f"Admin console > Directory > Users > {user} > Security")
        return {"user": user, "verdict": account["verdict"], "platform": platform, "steps": steps}

    if any(d.startswith("okta.") for d in by):
        okta = [e for d, fs in by.items() if d.startswith("okta.") for f in fs for e in f["evidence"]]
        add("okta.sessions", "Clear the Okta sessions and reset factors",
            "The Okta session and any factor the attacker enrolled sign them straight back in.", "manual", okta,
            where=f"Okta Admin Console > Directory > People > {user} > More Actions > Clear User Sessions, then Reset Multifactor")
    add("sessions", "Revoke all sessions and refresh tokens", "Stolen tokens survive a password reset.", "scripted", [])
    add("password", "Reset the password", "Removes the credential the attacker knows. You type the new one.", "scripted", [])
    seen_rules: set[str] = set()
    for f in by.get("mailbox.suspicious_inbox_rule", []) + by.get("mailbox.rule_in_place", []):
        name = f["facts"].get("rule_name")
        if not name or name in seen_rules:
            continue
        seen_rules.add(name)
        if _CONTROL.search(name) or INVISIBLE.search(name) or re.search("[\x80-\x9f]", name):
            add("rule.manual", f"Remove inbox rule '{text(name)}'", "It hides or diverts mail. Its name holds control "
                "or invisible characters, which a script can't match safely.", "manual", f["evidence"],
                where="Get-InboxRule -Mailbox <user>, then Remove-InboxRule -Identity <the rule's Identity>")
            continue
        add("rule", f"Remove inbox rule '{text(name)}'", "It hides or diverts mail.", "scripted", f["evidence"], rule_name=name)
    forwarding = by.get("mailbox.external_forwarding", []) + by.get("mailbox.forwarding_in_place", [])
    targets = sorted({f["facts"]["forward_to"] for f in forwarding if f["facts"].get("forward_to")})
    if targets:
        evidence = [e for f in forwarding for e in f["evidence"]]
        add("forwarding", "Turn off forwarding to " + ", ".join(text(t) for t in targets),
            "Mail is copied to the attacker.", "scripted", evidence, forward_to=targets)
    for f in by.get("identity.oauth_consent", []):
        app, app_id = f["facts"].get("app"), f["facts"].get("app_id")
        if f["facts"].get("admin_consent") or not _GUID.fullmatch(str(app_id or "")):
            add("consent.manual", f"Remove the consent grant of '{text(app)}'",
                "The app keeps mail access without the password. An admin consent or an app without an id affects "
                "other users, so this step is yours.", "manual", f["evidence"],
                where="Entra admin center > Enterprise applications > the app > Permissions; then Properties > Enabled "
                      "for users to sign-in: No")
        else:
            add("consent", f"Remove this user's consent grant to '{text(app)}'",
                "The app keeps mail access without the password.", "scripted", f["evidence"], app=app, app_id=app_id)
    for f in by.get("mailbox.permission_granted", []):
        params = f["facts"].get("parameters") or {}
        grantee = params.get("User") or params.get("Trustee")
        rights = params.get("AccessRights")
        if grantee and rights and "folder" not in f["summary"].lower():
            add("permission", f"Remove {text(rights)} for {text(grantee)}", "Delegated access is a second way back in.",
                "scripted", f["evidence"], grantee=grantee, rights=rights)
        else:
            add("permission.manual", "Review mailbox permissions added during the incident",
                "Delegated access is a second way back in.", "manual", f["evidence"],
                where=f"Get-MailboxPermission -Identity '{user}' and Get-MailboxFolderPermission")
    for f in by.get("identity.mfa_method_added", []):
        add("mfa", f"Remove the MFA method the attacker registered ({text(f['facts'].get('method'))}, "
                   f"{text(f['timestamp'])})",
            "It passes MFA after the reset. The logs don't give the method's id, so pick it from before.json.",
            "manual", f["evidence"], where="Entra admin center > Users > the user > Authentication methods")
    for f in by.get("identity.app_credential_added", []):
        add("app_credential", f"Remove credentials and owners added to '{text(f['facts'].get('app'))}'",
            "An app secret keeps working after every password reset.", "manual", f["evidence"],
            where="Entra admin center > App registrations > the app > Certificates & secrets, Owners")
    for f in by.get("identity.privilege_change", []):
        add("privilege", f"Undo '{text(f['facts'].get('operation'))}'", "Admin rights or a weaker policy let them back in.",
            "manual", f["evidence"], where="Entra admin center > Roles and administrators, Conditional Access")
    if "files.anonymous_sharing" in by:
        add("sharing", "Delete the 'Anyone' links created during the incident", "Anyone with the link can still download.",
            "manual", by["files.anonymous_sharing"][0]["evidence"],
            where="SharePoint admin center > Active sites > the user's OneDrive > Sharing")
    for f in by.get("signin.first_party_tool_abuse", [])[:1]:
        add("first_party_tool", f"Limit {text(f['facts'].get('app'))} to the people who need it",
            "Microsoft's developer tools skip the consent prompt, which is what the pasted-link lure abuses.", "manual",
            f["evidence"], where="Entra admin center > Enterprise applications > the app > Properties > Assignment required")
    if "identity.helpdesk_reset_takeover" in by:
        add("helpdesk", "Tighten how the help desk verifies callers", "A caller posing as this user got the reset.",
            "manual", by["identity.helpdesk_reset_takeover"][0]["evidence"],
            where="Help desk procedure: call back on the number on file, or a manager's approval, before any reset")
    if "teams.external_helpdesk_chat" in by:
        add("teams_external", "Allow Teams chats only from organizations you work with",
            "The fake help desk reached staff from its own tenant.", "manual",
            by["teams.external_helpdesk_chat"][0]["evidence"],
            where="Teams admin center > Users > External access > allow only specific domains")
    if "signin.device_code_phish" in by:
        add("device_code", "Block the device code flow", "Stops the same lure working on the next person.", "manual",
            by["signin.device_code_phish"][0]["evidence"],
            where="Entra admin center > Conditional Access > Authentication flows > Device code flow > Block")
    for f in by.get("identity.device_registered", []):
        add("device", f"Delete the device '{text(f['facts'].get('device'))}' registered during the incident",
            "Its Primary Refresh Token signs the attacker back in after a password reset.", "manual", f["evidence"],
            where="Entra admin center > Users > the user > Devices, or Remove-MgDevice")
    if "identity.mfa_swap" in by:
        add("mfa_swap", "Restore the user's own MFA methods", "The attacker deleted them and registered their own.",
            "manual", by["identity.mfa_swap"][0]["evidence"],
            where="Entra admin center > Users > the user > Authentication methods; re-register with the user in person")
    for f in by.get("mailflow.inbound_connector", []):
        add("connector", f"Remove the inbound connector '{text(f['facts'].get('connector'))}'",
            "It lets the attacker's servers send trusted mail in. Tenant-wide, so this step is yours.", "manual",
            f["evidence"], where="Exchange admin center > Mail flow > Connectors")
    for f in by.get("mailflow.transport_rule", []):
        add("transport_rule", f"Remove the mail flow rule '{text(f['facts'].get('rule'))}'",
            "It copies or unfilters mail for every mailbox. Tenant-wide, so this step is yours.", "manual",
            f["evidence"], where="Exchange admin center > Mail flow > Rules")
    for f in by.get("identity.backdoor_admin", []):
        add("backdoor_admin", f"Delete the backdoor account {text(f['facts'].get('account'))}",
            f"The attacker created it and gave it {text(f['facts'].get('role'))}.", "manual", f["evidence"],
            where="Entra admin center > Users; save its sign-in and audit history first")
    if "evasion.audit_tampering" in by:
        add("audit", "Turn auditing back on", "The attacker switched it off; nothing after that is reliably logged.",
            "manual", by["evasion.audit_tampering"][0]["evidence"],
            where="Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled $true; review Get-MailboxAuditBypassAssociation")
    if account.get("attacker_ips"):
        add("ips", "Block the attacker IPs: " + ", ".join(text(ip) for ip in account["attacker_ips"]),
            "Stops the same infrastructure coming back. Tenant-wide, so this step is yours.", "manual", [],
            where="Entra admin center > Conditional Access > Named locations")
    return {"user": user, "verdict": account["verdict"], "platform": platform, "steps": steps}


def build_plan(case: dict[str, Any]) -> dict[str, Any]:
    accounts = [a for a in case["accounts"] if a["verdict"] in ACTIVE and a.get("user")
                and not str(a["user"]).startswith(("host:", "app:"))]
    return {
        "format": "case-zero-contain/1",
        "tool": {"name": "case-zero", "version": __version__},
        "case_sha256": case.get("case_sha256"),
        "accounts": [plan_account(case, a) for a in accounts],
    }


SCRIPT_HEAD = r"""<#
Case Zero {version} containment script for {user_comment}
Verdict: {verdict}. Case {case_sha}.

READ EVERY STEP BEFORE RUNNING. Without -Apply this script changes nothing:
it connects, saves the account's current state to before.json and prints what
it would do. Run it once like that, read the output, then run it with -Apply.

Needs the Microsoft.Graph and ExchangeOnlineManagement modules and an admin
who can manage users, authentication methods, apps and mailboxes.
#>
[CmdletBinding()]
param([switch]$Apply)
$ErrorActionPreference = 'Stop'

$User = {user}
$Stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$Out = Join-Path $PSScriptRoot ({slug} + '-' + $Stamp)
New-Item -ItemType Directory -Force -Path $Out | Out-Null
Start-Transcript -Path (Join-Path $Out 'transcript.txt') | Out-Null
$Done = [System.Collections.Generic.List[object]]::new()

function Invoke-Step([string]$Number, [string]$Title, [scriptblock]$Action) {{
    Write-Host ""
    Write-Host "[$Number] $Title" -ForegroundColor Cyan
    if (-not $Apply) {{ Write-Host '    dry run: nothing changed (run again with -Apply)'; $Done.Add(@{{step=$Number; title=$Title; result='dry run'}}); return }}
    try {{ $result = & $Action; Write-Host "    $result" -ForegroundColor Green; $Done.Add(@{{step=$Number; title=$Title; result="$result"}}) }}
    catch {{ Write-Host "    FAILED: $_" -ForegroundColor Red; $Done.Add(@{{step=$Number; title=$Title; result="failed: $_"}}) }}
}}

function Show-Manual([string]$Number, [string]$Title, [string]$Where) {{
    Write-Host ""
    Write-Host "[$Number] MANUAL: $Title" -ForegroundColor Yellow
    Write-Host "    $Where"
    $Done.Add(@{{step=$Number; title=$Title; result='manual'}})
}}

Connect-MgGraph -NoWelcome -Scopes 'User.ReadWrite.All','UserAuthenticationMethod.Read.All','DelegatedPermissionGrant.ReadWrite.All','Application.Read.All'
Connect-ExchangeOnline -ShowBanner:$false

# Current state, saved before anything changes. Read-only.
$Before = [ordered]@{{
    user = $User
    taken_utc = (Get-Date).ToUniversalTime().ToString('o')
    inbox_rules = @(Get-InboxRule -Mailbox $User | Select-Object Name, Identity, Enabled, ForwardTo, ForwardAsAttachmentTo, RedirectTo, DeleteMessage, MoveToFolder, MarkAsRead)
    forwarding = Get-Mailbox -Identity $User | Select-Object ForwardingSmtpAddress, ForwardingAddress, DeliverToMailboxAndForward
    mailbox_permissions = @(Get-MailboxPermission -Identity $User | Where-Object {{ -not $_.IsInherited }} | Select-Object User, AccessRights)
    auth_methods = @(Get-MgUserAuthenticationMethod -UserId $User | Select-Object Id, @{{n='Type'; e={{ $_.AdditionalProperties['@odata.type'] }}}}, @{{n='Detail'; e={{ $_.AdditionalProperties['displayName'] }}}})
    consent_grants = @(Get-MgUserOauth2PermissionGrant -UserId $User -All | Select-Object Id, ClientId, Scope)
}}
$Before | ConvertTo-Json -Depth 6 | Set-Content -Encoding utf8 (Join-Path $Out 'before.json')
Write-Host "Saved the current state to $(Join-Path $Out 'before.json')"
if ($Apply) {{ Write-Host 'APPLY MODE: changes will be made.' -ForegroundColor Red }} else {{ Write-Host 'DRY RUN: nothing will be changed.' }}
"""

SCRIPT_TAIL = r"""
$Done | ConvertTo-Json -Depth 4 | Set-Content -Encoding utf8 (Join-Path $Out 'steps.json')
Stop-Transcript | Out-Null
Write-Host ""
Write-Host "Record written to $Out. After the cleanup, collect fresh logs and run: case-zero verify case.json <new evidence>"
"""


def _step_code(number: int, step: dict[str, Any]) -> str:
    n, title = ps(str(number)), ps(step["title"])
    if step["mode"] == "manual":
        return f"Show-Manual {n} {title} {ps(step.get('where', ''))}\n"
    key = step["key"]
    if key == "sessions":
        body = "Revoke-MgUserSignInSession -UserId $User | Out-Null; 'sessions revoked'"
    elif key == "password":
        body = ("$p = Read-Host -AsSecureString 'Type a new temporary password for the user'\n"
                "        $plain = [System.Net.NetworkCredential]::new('', $p).Password\n"
                "        Update-MgUser -UserId $User -PasswordProfile @{ForceChangePasswordNextSignIn = $true; Password = $plain}\n"
                "        $plain = $null; 'password reset, change required at next sign-in'")
    elif key == "rule":
        body = (f"$rules = @(Get-InboxRule -Mailbox $User | Where-Object {{ $_.Name -ceq {ps(step['rule_name'])} }})\n"
                "        if ($rules.Count -eq 0) { 'not found: already removed' }\n"
                "        elseif ($rules.Count -gt 1) { throw \"$($rules.Count) rules share this name; remove the right one by Identity (see before.json)\" }\n"
                "        else { Remove-InboxRule -Identity $rules[0].Identity -Confirm:$false; \"removed rule $($rules[0].Identity)\" }")
    elif key == "forwarding":
        targets = ", ".join(ps(t) for t in step["forward_to"])
        body = (f"$attacker = @({targets})\n"
                "        $m = Get-Mailbox -Identity $User\n"
                "        $current = \"$($m.ForwardingSmtpAddress)\" -replace '^smtp:', ''\n"
                "        if (-not $current -and -not $m.ForwardingAddress) { 'no forwarding set: already off' }\n"
                "        elseif ($attacker -contains $current) { Set-Mailbox -Identity $User -ForwardingSmtpAddress $null -DeliverToMailboxAndForward $false; \"removed forwarding to $current\" }\n"
                "        else { throw \"forwarding now points at '$current$($m.ForwardingAddress)', not the attacker's address; check it by hand\" }")
    elif key == "consent":
        body = (f"$sp = @(Get-MgServicePrincipal -Filter \"appId eq '$({ps(step['app_id'])})'\")\n"
                "        if ($sp.Count -ne 1) { throw 'app not found in the tenant: remove the grant by hand' }\n"
                "        $grants = @(Get-MgUserOauth2PermissionGrant -UserId $User -All | Where-Object { $_.ClientId -eq $sp[0].Id -and $_.ConsentType -eq 'Principal' })\n"
                "        foreach ($g in $grants) { Remove-MgOauth2PermissionGrant -OAuth2PermissionGrantId $g.Id }\n"
                "        \"removed $($grants.Count) grant(s) of this user to the app\"")
    elif key == "permission":
        body = (f"Remove-MailboxPermission -Identity $User -User {ps(step['grantee'])} -AccessRights {ps(step['rights'])} "
                "-InheritanceType All -Confirm:$false; 'permission removed'")
    else:  # pragma: no cover - every scripted key is handled above
        raise ValueError(key)
    return f"Invoke-Step {n} {title} {{\n        {body}\n}}\n"


def script(plan: dict[str, Any], account: dict[str, Any]) -> str:
    user = account["user"]
    head = SCRIPT_HEAD.format(version=__version__, user_comment=text(user), verdict=text(account["verdict"]),
                              case_sha=text(plan.get("case_sha256") or "unknown"), user=ps(user), slug=ps(slug(user)))
    lines = [head]
    for number, step in enumerate(account["steps"], 1):
        lines.append(f"\n# {number}. {text(step['title'])}. {text(step['why'])}\n")
        lines.append(_step_code(number, step))
    lines.append(SCRIPT_TAIL)
    return "".join(lines)


def checklist(account: dict[str, Any]) -> str:
    out = [f"# Containment checklist: {text(account['user'])}", "",
           f"Verdict: {text(account['verdict'])}. Tick each step when it is done, and note the time.", ""]
    for number, step in enumerate(account["steps"], 1):
        how = "Scripted in the .ps1" if step["mode"] == "scripted" else text(step.get("where", ""))
        out.append(f"- [ ] **{number}. {text(step['title'])}.** {text(step['why'])}  ")
        out.append(f"      {how}. Done at: ______")
    out += ["", "After the cleanup, collect fresh logs and run `case-zero verify case.json <new evidence>`.", ""]
    return "\n".join(out)


def readme(plan: dict[str, Any]) -> str:
    out = ["# Containment pack", "",
           f"Written by Case Zero {__version__} from case `{text(plan.get('case_sha256') or 'unknown')}`. "
           "Case Zero does not run any of this. A person reads it and runs it.", ""]
    if not plan["accounts"]:
        out += ["No account is confirmed or likely compromised, so there is nothing to contain.", ""]
        return "\n".join(out)
    out += ["## How to use it", "",
            "1. Read the script for each account. Every step says what it changes and why.",
            "2. Run it without `-Apply`. It connects, saves the account's current state to `before.json` and changes nothing.",
            "3. Run it again with `-Apply`. It acts only on the exact rule, forwarding address and app the case names, "
            "and stops on anything that no longer matches.",
            "4. Do the manual steps in the checklist.",
            "5. A day later, collect fresh logs and run `case-zero verify case.json <new evidence>` to prove the cleanup.", "",
            "## Accounts", ""]
    for account in plan["accounts"]:
        scripted = sum(1 for s in account["steps"] if s["mode"] == "scripted")
        manual = len(account["steps"]) - scripted
        files = (f"`checklist-{slug(account['user'])}.md`" if account["platform"] == "google" else
                 f"`contain-{slug(account['user'])}.ps1` and `checklist-{slug(account['user'])}.md`")
        out.append(f"- **{text(account['user'])}** ({text(account['verdict'])}, {account['platform']}): "
                   f"{scripted} scripted and {manual} manual steps in {files}.")
    out.append("")
    return "\n".join(out)


def write_pack(case: dict[str, Any], out: Path) -> dict[str, Any]:
    out.mkdir(parents=True, exist_ok=True)
    plan = build_plan(case)
    written = ["README.md", "plan.json"]
    for account in plan["accounts"]:
        name = slug(account["user"])
        if account["platform"] != "google":
            (out / f"contain-{name}.ps1").write_text(script(plan, account), encoding="utf-8-sig", newline="\r\n")
            written.append(f"contain-{name}.ps1")
        (out / f"checklist-{name}.md").write_text(checklist(account), encoding="utf-8")
        written.append(f"checklist-{name}.md")
    (out / "README.md").write_text(readme(plan), encoding="utf-8")
    (out / "plan.json").write_text(json.dumps(plan, indent=2), encoding="utf-8")
    return {"plan": plan, "files": written}
