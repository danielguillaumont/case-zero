"""Root cause and hardening: what would have stopped this attack, and is it in place now?

Every serious finding points at the control that blocks its technique. When the evidence carries the tenant's
configuration (``TenantConfiguration/``, written by ``case-zero collect``), each control is also checked against
the actual Conditional Access policies, consent settings, authentication methods and security defaults, so the
answer is "this gap is confirmed" rather than "consider this". Controls the export can't show are marked as such,
never guessed.

Reading is all this module does: it never changes a tenant.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Collection

CONFIG_FOLDER = "TenantConfiguration"
CONFIG_FILES = {
    "conditional_access": "ConditionalAccessPolicies.json",
    "authorization": "AuthorizationPolicy.json",
    "auth_methods": "AuthenticationMethodsPolicy.json",
    "security_defaults": "SecurityDefaults.json",
}
MAX_CONFIG_BYTES = 20 * 1024 * 1024
PHISHING_RESISTANT = "00000000-0000-0000-0000-000000000004"  # built-in authentication strength
DEV_TOOL_APPS = {"04b07795-8ddb-461a-bbee-02f9e1bf7b46", "1950a258-227b-4e31-a9cf-717495945fc2",
                 "14d82eec-204b-4c2f-b7e8-296a70dab67e", "797f4846-ba00-4fd7-ba43-dac1f8f63013"}

IN_PLACE, PARTIAL, GAP, UNKNOWN = "in_place", "partial", "gap", "not_in_export"
STATUS_TEXT = {IN_PLACE: "In place", PARTIAL: "Partly in place", GAP: "Gap confirmed", UNKNOWN: "Check by hand"}


# ------------------------------------------------------------------ reading the configuration


def load_config(root: Path, *, bare: bool = False) -> dict[str, Any] | None:
    """The tenant configuration exported beside the logs, or None when there is none.

    With ``bare``, a folder that holds the configuration files itself is read too (``case-zero posture`` on a
    ``TenantConfiguration`` folder alone).
    """
    folder = root / CONFIG_FOLDER
    if not folder.is_dir():
        if not (bare and any((root / name).is_file() for name in CONFIG_FILES.values())):
            return None
        folder = root
    config: dict[str, Any] = {}
    for key, name in CONFIG_FILES.items():
        path = folder / name
        if not path.is_file() or path.is_symlink() or path.stat().st_size > MAX_CONFIG_BYTES:
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            continue
        if isinstance(data, dict) and isinstance(data.get("value"), list) and key == "conditional_access":
            data = data["value"]
        config[key] = data
    return config or None


def _policies(config: dict[str, Any]) -> list[dict[str, Any]]:
    policies = config.get("conditional_access")
    return [p for p in policies if isinstance(p, dict) and p.get("state") == "enabled"] if isinstance(policies, list) else []


def _get(value: Any, *path: str) -> Any:
    for key in path:
        value = value.get(key) if isinstance(value, dict) else None
    return value


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _everyone(policy: dict[str, Any]) -> bool:
    return "All" in _list(_get(policy, "conditions", "users", "includeUsers"))


def _admins_only(policy: dict[str, Any]) -> bool:
    return not _everyone(policy) and bool(_list(_get(policy, "conditions", "users", "includeRoles")))


def _all_apps(policy: dict[str, Any]) -> bool:
    return "All" in _list(_get(policy, "conditions", "applications", "includeApplications"))


def _controls(policy: dict[str, Any]) -> set[str]:
    return {str(c).lower() for c in _list(_get(policy, "grantControls", "builtInControls"))}


def _strength(policy: dict[str, Any]) -> dict[str, Any]:
    strength = _get(policy, "grantControls", "authenticationStrength")
    return strength if isinstance(strength, dict) else {}


def _user_actions(policy: dict[str, Any]) -> set[str]:
    return {str(a).lower() for a in _list(_get(policy, "conditions", "applications", "includeUserActions"))}


def _security_defaults(config: dict[str, Any]) -> bool:
    return _get(config, "security_defaults", "isEnabled") is True


def _named(policies: list[dict[str, Any]]) -> str:
    return ", ".join(f"'{str(p.get('displayName') or '?')[:80]}'" for p in policies[:3])


# ------------------------------------------------------------------ checks: (status, what the export shows)

Check = Callable[[dict[str, Any]], tuple[str, str]]


def _check_device_code(config: dict[str, Any]) -> tuple[str, str]:
    hits = [p for p in _policies(config) if "block" in _controls(p)
            and "devicecodeflow" in str(_get(p, "conditions", "authenticationFlows", "transferMethods") or "").lower()]
    if any(_everyone(p) for p in hits):
        return IN_PLACE, f"Conditional Access blocks the device code flow: {_named(hits)}."
    if hits:
        return PARTIAL, f"The device code flow is blocked only for some users: {_named(hits)}."
    return GAP, "No enabled Conditional Access policy blocks the device code flow."


def _check_legacy(config: dict[str, Any]) -> tuple[str, str]:
    hits = [p for p in _policies(config) if "block" in _controls(p)
            and {"exchangeactivesync", "other"} <= {str(c).lower() for c in _list(_get(p, "conditions", "clientAppTypes"))}]
    if any(_everyone(p) for p in hits):
        return IN_PLACE, f"Legacy authentication is blocked: {_named(hits)}."
    if _security_defaults(config):
        return IN_PLACE, "Security defaults are on, which block legacy authentication."
    if hits:
        return PARTIAL, f"Legacy authentication is blocked only for some users: {_named(hits)}."
    return GAP, "Nothing blocks legacy authentication (IMAP, POP, SMTP AUTH, ActiveSync)."


def _check_mfa(config: dict[str, Any]) -> tuple[str, str]:
    hits = [p for p in _policies(config) if _all_apps(p) and ("mfa" in _controls(p) or _strength(p))]
    if any(_everyone(p) for p in hits):
        return IN_PLACE, f"MFA is required for everyone: {_named([p for p in hits if _everyone(p)])}."
    if _security_defaults(config):
        return IN_PLACE, "Security defaults are on, which require MFA registration and prompt when risky."
    if hits:
        return PARTIAL, f"MFA is required only for some users: {_named(hits)}."
    return GAP, "No enabled policy requires MFA for every user, and security defaults are off."


def _check_phishing_resistant(config: dict[str, Any]) -> tuple[str, str]:
    hits = [p for p in _policies(config) if _strength(p).get("id") == PHISHING_RESISTANT
            or "phishing-resistant" in str(_strength(p).get("displayName") or "").lower()]
    if any(_everyone(p) for p in hits):
        return IN_PLACE, f"Phishing-resistant MFA is required for everyone: {_named(hits)}."
    if hits:
        who = "administrators" if all(_admins_only(p) for p in hits) else "some users"
        return PARTIAL, f"Phishing-resistant MFA is required only for {who}: {_named(hits)}."
    return GAP, ("No policy requires phishing-resistant MFA (passkeys, Windows Hello, FIDO2), so a proxy "
                 "phishing page can still relay the sign-in.")


def _check_token_binding(config: dict[str, Any]) -> tuple[str, str]:
    device = [p for p in _policies(config) if _controls(p) & {"compliantdevice", "domainjoineddevice"}]
    bound = [p for p in _policies(config) if _get(p, "sessionControls", "secureSignInSession", "isEnabled") is True]
    if any(_everyone(p) for p in device + bound):
        return IN_PLACE, f"Sign-ins must come from a managed device or a bound token: {_named(device + bound)}."
    if device or bound:
        return PARTIAL, f"Managed devices or token protection are required only for some users: {_named(device + bound)}."
    return GAP, "Nothing requires a managed device or token protection, so a stolen session works from any computer."


def _check_consent(config: dict[str, Any]) -> tuple[str, str]:
    assigned = _get(config, "authorization", "defaultUserRolePermissions", "permissionGrantPoliciesAssigned")
    if not isinstance(assigned, list):
        return UNKNOWN, "The consent setting is not in the export."
    names = " ".join(str(a).lower() for a in assigned)
    if "legacy" in names:
        return GAP, "Users can consent to any app for their own data (the legacy default)."
    if "low" in names:
        return PARTIAL, "Users can consent to low-risk permissions from verified publishers."
    return IN_PLACE, "Users can't consent to apps; an admin approves each request."


def _check_user_action(action: str, label: str) -> Check:
    def check(config: dict[str, Any]) -> tuple[str, str]:
        hits = [p for p in _policies(config) if action in _user_actions(p)]
        if any(_everyone(p) for p in hits):
            return IN_PLACE, f"Conditional Access protects {label}: {_named(hits)}."
        if hits:
            return PARTIAL, f"Only some users' {label} is protected: {_named(hits)}."
        return GAP, f"No Conditional Access policy protects {label}, so a stolen session can do it from anywhere."
    return check


def _check_dev_tools(config: dict[str, Any]) -> tuple[str, str]:
    hits = [p for p in _policies(config)
            if DEV_TOOL_APPS & {str(a).lower() for a in _list(_get(p, "conditions", "applications", "includeApplications"))}]
    if hits:
        return PARTIAL, f"A policy targets Microsoft's developer tools: {_named(hits)}. Check who it leaves out."
    return GAP, "No policy limits who can sign in to the Azure CLI, Azure PowerShell or the Graph tools."


def _check_number_matching(config: dict[str, Any]) -> tuple[str, str]:
    methods = _list(_get(config, "auth_methods", "authenticationMethodConfigurations"))
    authenticator = next((m for m in methods if isinstance(m, dict) and str(m.get("id")).lower() == "microsoftauthenticator"), None)
    if authenticator is None:
        return IN_PLACE, "Microsoft has required number matching for every Authenticator push since May 2023."
    if str(authenticator.get("state")).lower() == "disabled":
        return IN_PLACE, "Authenticator push is turned off."
    context = _get(authenticator, "featureSettings", "displayAppInformationRequiredState", "state")
    if str(context).lower() == "enabled":
        return IN_PLACE, "Pushes require number matching and show the app and location."
    return PARTIAL, "Pushes require number matching but don't show the app and location, which helps users spot a fake prompt."


@dataclass(frozen=True)
class Control:
    id: str
    title: str
    stops: str
    how: str
    check: Check | None = None


CONTROLS = {c.id: c for c in [
    Control("phishing_resistant_mfa", "Phishing-resistant MFA", "Proxy phishing pages (AiTM) and push approval tricks",
            "Entra admin center > Conditional Access > require authentication strength 'Phishing-resistant MFA'; roll out passkeys",
            _check_phishing_resistant),
    Control("token_binding", "Managed devices or token protection", "A stolen session cookie or token used from another computer",
            "Conditional Access > require a compliant or hybrid-joined device, or enable token protection for sign-in sessions",
            _check_token_binding),
    Control("block_device_code", "Block the device code flow", "Device code phishing",
            "Conditional Access > Conditions > Authentication flows > Device code flow > Block", _check_device_code),
    Control("number_matching", "Number matching with app and location", "MFA push fatigue",
            "Entra admin center > Authentication methods > Microsoft Authenticator > show application name and location",
            _check_number_matching),
    Control("mfa_everyone", "MFA for every user and app", "Password spray and stolen passwords",
            "Conditional Access > all users, all resources > require MFA (or turn on security defaults)", _check_mfa),
    Control("block_legacy_auth", "Block legacy authentication", "Password spray through IMAP, POP, SMTP AUTH or ActiveSync",
            "Conditional Access > Client apps: Exchange ActiveSync and other clients > Block", _check_legacy),
    Control("restrict_user_consent", "Admin approval for app consent", "Illicit consent grants to mail-reading apps",
            "Entra admin center > Enterprise applications > Consent and permissions > do not allow user consent; turn on the admin consent workflow",
            _check_consent),
    Control("restrict_dev_tools", "Limit Microsoft's developer tools", "ConsentFix and other first-party app abuse",
            "Require assignment on the Azure CLI and Azure PowerShell service principals, or block them for non-admins in Conditional Access",
            _check_dev_tools),
    Control("protect_security_info", "Protect security info registration", "An attacker registering their own MFA method",
            "Conditional Access > User actions > Register security information > require a trusted location or compliant device",
            _check_user_action("urn:user:registersecurityinfo", "security info registration")),
    Control("protect_device_registration", "Protect device registration", "Rogue devices that survive a password reset",
            "Conditional Access > User actions > Register or join devices > require MFA; limit who can join devices",
            _check_user_action("urn:user:registerdevice", "device registration")),
    Control("helpdesk_verification", "Verify help desk callers", "Help desk social engineering",
            "Call back on the number on file or get a manager's approval before any reset; hand over a Temporary Access Pass in person"),
    Control("teams_external_allowlist", "Allow Teams chats only from known organizations", "Fake help desk chats from attacker tenants",
            "Teams admin center > Users > External access > allow only specific domains"),
    Control("block_auto_forward", "Block automatic external forwarding", "Mail quietly copied out of the tenant",
            "Microsoft Defender > Anti-spam > outbound policy > Automatic forwarding: Off"),
    Control("privileged_access", "Just-in-time admin roles", "A stolen session that already holds admin rights",
            "Entra ID Privileged Identity Management: make admin roles eligible, not permanent, and require phishing-resistant MFA to activate"),
    Control("audit_alerting", "Alert on audit and security changes", "An attacker switching auditing off to hide",
            "Alert on Set-AdminAuditLogConfig, Set-Mailbox -AuditEnabled and Conditional Access deletions"),
    Control("app_credential_policy", "Restrict app credentials", "Secrets added to apps as a backdoor",
            "Entra admin center > App management policies: block new password secrets, limit certificate lifetime"),
    Control("workload_identity", "Limit where apps can sign in from", "A leaked application secret used from anywhere",
            "Conditional Access for workload identities (Workload Identities Premium): allow each app only from its own addresses; "
            "prefer managed identities or certificates over secrets"),
    Control("app_least_privilege", "Apps that reach only the mailboxes they need", "One app exposing every mailbox",
            "Exchange Online > RBAC for Applications: scope Mail.Read to named mailboxes instead of the whole tenant"),
    Control("reject_direct_send", "Reject Direct Send", "Mail that looks internal, sent with no account",
            "Exchange Online PowerShell: Set-OrganizationConfig -RejectDirectSend $true, after moving scanners and apps to a connector"),
    Control("payroll_callback", "Call back before changing pay details", "Salary redirected to a thief",
            "HR policy: confirm every bank change by phone on the number on file, never by email alone"),
]}

# Which controls stop which detections. The first control listed is the one that would have stopped the attack
# outright; the rest limit the damage.
STOPPED_BY: dict[str, tuple[str, ...]] = {
    "signin.scripted_client": ("phishing_resistant_mfa", "token_binding"),
    "signin.session_moved": ("token_binding", "phishing_resistant_mfa"),
    "app.signin_new_network": ("workload_identity", "app_credential_policy"),
    "app.mailbox_sweep": ("app_least_privilege",),
    "mail.direct_send_spoof": ("reject_direct_send",),
    "mail.payroll_change": ("payroll_callback",),
    "signin.unfamiliar_infrastructure": ("phishing_resistant_mfa", "token_binding"),
    "signin.new_country": ("phishing_resistant_mfa", "token_binding"),
    "signin.device_code_phish": ("block_device_code",),
    "signin.mfa_fatigue": ("phishing_resistant_mfa", "number_matching"),
    "signin.spray_success": ("mfa_everyone", "block_legacy_auth"),
    "signin.legacy_auth": ("block_legacy_auth",),
    "signin.first_party_tool_abuse": ("restrict_dev_tools", "token_binding"),
    "identity.helpdesk_reset_takeover": ("helpdesk_verification", "protect_security_info"),
    "teams.external_helpdesk_chat": ("teams_external_allowlist",),
    "identity.oauth_consent": ("restrict_user_consent",),
    "identity.mfa_method_added": ("protect_security_info",),
    "identity.mfa_swap": ("protect_security_info",),
    "identity.device_registered": ("protect_device_registration",),
    "signin.device_registration_service": ("protect_device_registration",),
    "mailbox.external_forwarding": ("block_auto_forward",),
    "mailbox.forwarding_in_place": ("block_auto_forward",),
    "mailflow.auto_forward_enabled": ("block_auto_forward", "audit_alerting"),
    "mailflow.inbound_connector": ("privileged_access",),
    "mailflow.transport_rule": ("privileged_access",),
    "identity.backdoor_admin": ("privileged_access",),
    "google.oauth_mail_grant": ("restrict_user_consent",),
    "google.app_mail_access": ("restrict_user_consent",),
    "google.forwarding_out_of_domain": ("block_auto_forward",),
    "google.account_security_changed": ("protect_security_info",),
    "okta.push_fatigue": ("phishing_resistant_mfa", "number_matching"),
    "okta.factor_added": ("protect_security_info",),
    "identity.privilege_change": ("privileged_access",),
    "evasion.audit_tampering": ("audit_alerting", "privileged_access"),
    "evasion.security_weakened": ("audit_alerting", "privileged_access"),
    "identity.app_credential_added": ("app_credential_policy",),
}
ENTRY_PHASES = ("initial_access",)

# Where the identity provider isn't Entra, the fix lives in another console.
PLATFORM_HOW: dict[str, dict[str, str]] = {
    "google": {
        "phishing_resistant_mfa": "Google Admin console > Security > 2-Step Verification > allowed methods: only security keys and passkeys",
        "token_binding": "Google Admin console > Security > Context-Aware Access: require a managed device for Gmail and Drive",
        "mfa_everyone": "Google Admin console > Security > 2-Step Verification > enforcement: on, for every organizational unit",
        "restrict_user_consent": "Google Admin console > Security > API controls > restrict third-party apps to the ones you trust",
        "block_auto_forward": "Google Admin console > Apps > Gmail > End user access > automatic forwarding: off",
        "protect_security_info": "Google Admin console > Security > Advanced Protection Program for high-risk users; alert on recovery changes",
    },
    "okta": {
        "phishing_resistant_mfa": "Okta Admin > Security > Authentication policies: require phishing-resistant authenticators (FastPass, FIDO2)",
        "number_matching": "Okta Admin > Security > Authenticators > Okta Verify: number challenge for every push",
        "protect_security_info": "Okta Admin > Security > Authenticators > enrollment policy: require an existing factor and a trusted network",
    },
}


def _status(control: Control, config: dict[str, Any] | None) -> tuple[str, str]:
    if control.check is None:
        return UNKNOWN, "Not visible in an Entra export: confirm with the team that owns it."
    if config is None:
        return UNKNOWN, "The evidence has no tenant configuration. 'case-zero collect' exports it."
    return control.check(config)


def assess(findings: list[dict[str, Any]], config: dict[str, Any] | None,
           platforms: Collection[str] = ("microsoft365",)) -> dict[str, Any]:
    """Root causes for the serious findings of a case, and the tenant's standing on every control."""
    how = {}
    for platform in ("okta", "google"):
        if platform in platforms:
            how.update(PLATFORM_HOW[platform])
    serious = [f for f in findings if f.get("severity") in ("high", "medium")]
    # The way in comes first; among ways in, a high finding outranks the lure that led to it (a fake help desk chat
    # reaches many people, the help desk reset is what handed one account over).
    order = sorted(serious, key=lambda f: (f.get("phase") not in ENTRY_PHASES, f.get("severity") != "high",
                                           f.get("timestamp") or ""))
    causes: dict[str, dict[str, Any]] = {}
    for finding in order:
        for rank, control_id in enumerate(STOPPED_BY.get(finding["detection"], ())):
            control = CONTROLS[control_id]
            entry = causes.get(control_id)
            if entry is None:
                status, shows = _status(control, config)
                entry = causes[control_id] = {
                    "control": control_id, "title": control.title, "stops": control.stops,
                    "how": how.get(control_id, control.how),
                    "status": status, "status_text": STATUS_TEXT[status], "shows": shows,
                    "would_have_stopped": False, "findings": [], "accounts": [],
                }
            entry["would_have_stopped"] |= rank == 0 and finding.get("phase") in ENTRY_PHASES
            if finding["detection"] not in entry["findings"]:
                entry["findings"].append(finding["detection"])
            if finding.get("user") and finding["user"] not in entry["accounts"]:
                entry["accounts"].append(finding["user"])
    root = next((c for c in causes.values() if c["would_have_stopped"]), None)
    if root is None and causes:
        # No serious sign-in finding (consent phishing, a help desk call): the earliest serious technique is the way in.
        root = next(iter(causes.values()))
        root["would_have_stopped"] = True
    checks = []
    if config is not None:
        for control in CONTROLS.values():
            if control.check is None:
                continue
            status, shows = control.check(config)
            checks.append({"control": control.id, "title": control.title, "status": status,
                           "status_text": STATUS_TEXT[status], "shows": shows, "how": control.how})
    return {
        "configuration": config is not None,
        "configuration_files": sorted(config) if config else [],
        "root_cause": _sentence(root) if root else None,
        "root_control": root["control"] if root else None,
        "controls": sorted(causes.values(), key=lambda c: (c is not root, not c["would_have_stopped"], _rank(c["status"]))),
        "checks": checks,
    }


def _rank(status: str) -> int:
    return {GAP: 0, PARTIAL: 1, UNKNOWN: 2, IN_PLACE: 3}[status]


def _sentence(cause: dict[str, Any]) -> str:
    what = {GAP: "was missing", PARTIAL: "was only partly in place", UNKNOWN: "would have stopped it",
            IN_PLACE: "is in place now, so check when it was turned on and who it leaves out"}[cause["status"]]
    if cause["status"] == UNKNOWN:
        return f"{cause['title']} would have stopped this ({cause['stops'].lower()})."
    return f"{cause['title']} {what}. {cause['shows']}"


def summary_lines(posture: dict[str, Any]) -> list[str]:
    """Plain text for the terminal."""
    lines = []
    if posture.get("root_cause"):
        lines.append(f"Root cause: {posture['root_cause']}")
    for control in posture.get("controls", []):
        mark = "*" if control["would_have_stopped"] else "-"
        lines.append(f"  {mark} {control['title']}: {control['status_text']}. {control['how']}")
    return lines
