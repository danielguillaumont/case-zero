"""A synthetic tenant configuration: what ``case-zero collect`` writes to ``TenantConfiguration/``.

The baseline is a tenant that did the basics: MFA for everyone, legacy authentication blocked, phishing-resistant
MFA for administrators only, users allowed to consent to low-risk permissions. Each scenario opens the gap its
attack walks through, so the demo can show a root cause that is confirmed by the settings rather than guessed.
Nothing here is random: the same scenario always gives the same settings.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from casezero.posture import CONFIG_FILES, CONFIG_FOLDER, PHISHING_RESISTANT

ADMIN_ROLES = ["62e90394-69f5-4237-9190-012177145e10", "194ae4cb-b126-40b2-bd5b-6091b380977d"]


def _policy(number: int, name: str, conditions: dict[str, Any], grant: dict[str, Any] | None = None,
            session: dict[str, Any] | None = None, users: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "id": f"00000000-0000-4000-8000-{number:012d}",
        "displayName": name,
        "state": "enabled",
        "createdDateTime": "2025-03-04T15:20:00Z",
        "conditions": {
            "users": users or {"includeUsers": ["All"], "excludeUsers": [], "includeRoles": []},
            "applications": {"includeApplications": ["All"], "includeUserActions": []},
            **conditions,
        },
        "grantControls": grant,
        "sessionControls": session,
    }


def build(scenario: str) -> dict[str, Any]:
    """The four configuration exports, keyed by file name."""
    mfa_users = {"includeUsers": ["All"], "excludeUsers": [], "includeRoles": []}
    if scenario == "spray":
        mfa_users = {"includeUsers": [], "excludeUsers": [], "includeRoles": ADMIN_ROLES}
    policies = [
        _policy(1, "Require MFA for all users", {"clientAppTypes": ["all"]},
                {"operator": "OR", "builtInControls": ["mfa"]}, users=mfa_users),
        _policy(2, "Phishing-resistant MFA for administrators", {"clientAppTypes": ["all"]},
                {"operator": "OR", "builtInControls": [],
                 "authenticationStrength": {"id": PHISHING_RESISTANT, "displayName": "Phishing-resistant MFA"}},
                users={"includeUsers": [], "excludeUsers": [], "includeRoles": ADMIN_ROLES}),
    ]
    if scenario != "spray":
        policies.append(_policy(3, "Block legacy authentication", {"clientAppTypes": ["exchangeActiveSync", "other"]},
                                {"operator": "OR", "builtInControls": ["block"]}))
    if scenario not in ("device_code", "device_registration"):
        policies.append(_policy(4, "Block device code flow", {"authenticationFlows": {"transferMethods": "deviceCodeFlow"}},
                                {"operator": "OR", "builtInControls": ["block"]}))
    if scenario not in ("helpdesk_vishing", "aitm", "mfa_fatigue", "aitm_spread"):
        policies.append(_policy(5, "Register security info from the office", {"locations": {"includeLocations": ["All"],
                                                                                           "excludeLocations": ["AllTrusted"]}},
                                {"operator": "OR", "builtInControls": ["block"]},
                                users={"includeUsers": ["All"], "excludeUsers": [], "includeRoles": []}))
        policies[-1]["conditions"]["applications"] = {"includeApplications": [],
                                                      "includeUserActions": ["urn:user:registersecurityinfo"]}
    if scenario != "device_registration":
        policies.append(_policy(6, "Require MFA to join devices", {}, {"operator": "OR", "builtInControls": ["mfa"]}))
        policies[-1]["conditions"]["applications"] = {"includeApplications": [], "includeUserActions": ["urn:user:registerdevice"]}
    consent = "ManagePermissionGrantsForSelf.microsoft-user-default-legacy" if scenario == "oauth_consent" else \
        "ManagePermissionGrantsForSelf.microsoft-user-default-low"
    authorization = {
        "id": "authorizationPolicy",
        "allowInvitesFrom": "adminsAndGuestInviters",
        "defaultUserRolePermissions": {"allowedToCreateApps": False, "permissionGrantPoliciesAssigned": [consent]},
    }
    methods = {
        "id": "authenticationMethodsPolicy",
        "authenticationMethodConfigurations": [
            {"id": "MicrosoftAuthenticator", "state": "enabled",
             "featureSettings": {"displayAppInformationRequiredState": {"state": "disabled" if scenario == "mfa_fatigue" else "enabled"},
                                 "displayLocationInformationRequiredState": {"state": "disabled" if scenario == "mfa_fatigue" else "enabled"}}},
            {"id": "Fido2", "state": "enabled"},
            {"id": "Sms", "state": "enabled"},
        ],
    }
    defaults = {"id": "00000000-0000-0000-0000-000000000005", "displayName": "Security Defaults", "isEnabled": False}
    return {
        CONFIG_FILES["conditional_access"]: {"value": policies},
        CONFIG_FILES["authorization"]: authorization,
        CONFIG_FILES["auth_methods"]: methods,
        CONFIG_FILES["security_defaults"]: defaults,
    }


def write(scenario: str, evidence: Path) -> list[str]:
    folder = evidence / CONFIG_FOLDER
    folder.mkdir(parents=True, exist_ok=True)
    files = build(scenario)
    for name, data in files.items():
        (folder / name).write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    return sorted(files)
