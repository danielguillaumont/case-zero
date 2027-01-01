"""MITRE ATT&CK for a case: each detection's techniques, and a layer for the ATT&CK Navigator.

The mapping is to Enterprise ATT&CK (cloud and SaaS techniques). A detection maps only to techniques it is direct
evidence of; Case Zero doesn't pad a layer with techniques it merely suspects.
"""

from __future__ import annotations

import json
from typing import Any

# detection id -> (technique id, technique name), most specific first.
TECHNIQUES: dict[str, tuple[tuple[str, str], ...]] = {
    "signin.unfamiliar_infrastructure": (("T1078.004", "Valid Accounts: Cloud Accounts"),),
    "signin.scripted_client": (("T1557", "Adversary-in-the-Middle"), ("T1078.004", "Valid Accounts: Cloud Accounts")),
    "signin.mfa_fatigue": (("T1621", "Multi-Factor Authentication Request Generation"),),
    "signin.new_country": (("T1078.004", "Valid Accounts: Cloud Accounts"),),
    "signin.legacy_auth": (("T1078.004", "Valid Accounts: Cloud Accounts"),),
    "signin.device_code_phish": (("T1528", "Steal Application Access Token"), ("T1566.002", "Phishing: Spearphishing Link")),
    "signin.first_party_tool_abuse": (("T1528", "Steal Application Access Token"),),
    "identity.helpdesk_reset_takeover": (("T1656", "Impersonation"), ("T1078.004", "Valid Accounts: Cloud Accounts")),
    "teams.external_helpdesk_chat": (("T1566.003", "Phishing: Spearphishing via Service"), ("T1656", "Impersonation")),
    "signin.spray_success": (("T1110.003", "Brute Force: Password Spraying"),),
    "mailbox.suspicious_inbox_rule": (("T1564.008", "Hide Artifacts: Email Hiding Rules"),),
    "mailbox.external_forwarding": (("T1114.003", "Email Collection: Email Forwarding Rule"),),
    "mailbox.rule_in_place": (("T1564.008", "Hide Artifacts: Email Hiding Rules"),),
    "mailbox.forwarding_in_place": (("T1114.003", "Email Collection: Email Forwarding Rule"),),
    "mailbox.permission_granted": (("T1098.002", "Account Manipulation: Additional Email Delegate Permissions"),),
    "identity.mfa_method_added": (("T1098.005", "Account Manipulation: Device Registration"),),
    "identity.oauth_consent": (("T1528", "Steal Application Access Token"),),
    "identity.app_credential_added": (("T1098.001", "Account Manipulation: Additional Cloud Credentials"),),
    "identity.privilege_change": (("T1098.003", "Account Manipulation: Additional Cloud Roles"),),
    "identity.device_registered": (("T1098.005", "Account Manipulation: Device Registration"),),
    "signin.device_registration_service": (("T1098.005", "Account Manipulation: Device Registration"),),
    "identity.mfa_swap": (("T1556.006", "Modify Authentication Process: Multi-Factor Authentication"),
                          ("T1098.005", "Account Manipulation: Device Registration")),
    "mailflow.inbound_connector": (("T1562", "Impair Defenses"),),
    "mailflow.transport_rule": (("T1114.003", "Email Collection: Email Forwarding Rule"),),
    "mailflow.auto_forward_enabled": (("T1114.003", "Email Collection: Email Forwarding Rule"),),
    "mailflow.power_automate_flow": (("T1114.003", "Email Collection: Email Forwarding Rule"),),
    "identity.backdoor_admin": (("T1136.003", "Create Account: Cloud Account"), ("T1098.003", "Account Manipulation: Additional Cloud Roles")),
    "evasion.audit_tampering": (("T1562.008", "Impair Defenses: Disable or Modify Cloud Logs"),),
    "evasion.security_weakened": (("T1556.009", "Modify Authentication Process: Conditional Access Policies"),),
    "evasion.hidden_text": (("T1036", "Masquerading"),),
    "google.account_warning": (("T1078.004", "Valid Accounts: Cloud Accounts"),),
    "google.forwarding_out_of_domain": (("T1114.003", "Email Collection: Email Forwarding Rule"),),
    "google.oauth_mail_grant": (("T1528", "Steal Application Access Token"),),
    "google.app_mail_access": (("T1114.002", "Email Collection: Remote Email Collection"),),
    "google.account_security_changed": (("T1098.005", "Account Manipulation: Device Registration"),),
    "okta.push_fatigue": (("T1621", "Multi-Factor Authentication Request Generation"),),
    "okta.risk_flagged": (("T1078.004", "Valid Accounts: Cloud Accounts"),),
    "okta.factor_added": (("T1098.005", "Account Manipulation: Device Registration"),),
    "mail.bulk_access_unfamiliar": (("T1114.002", "Email Collection: Remote Email Collection"),),
    "files.bulk_download_unfamiliar": (("T1530", "Data from Cloud Storage"),),
    "files.anonymous_sharing": (("T1567", "Exfiltration Over Web Service"),),
    "mail.send_from_unfamiliar": (("T1534", "Internal Spearphishing"), ("T1657", "Financial Theft")),
    "signin.session_moved": (("T1539", "Steal Web Session Cookie"), ("T1550.004", "Use Alternate Authentication Material: Web Session Cookie")),
    "graph.mail_harvest": (("T1114.002", "Email Collection: Remote Email Collection"),),
    "graph.directory_recon": (("T1087.004", "Account Discovery: Cloud Account"),),
    "app.signin_new_network": (("T1078.004", "Valid Accounts: Cloud Accounts"), ("T1550.001", "Use Alternate Authentication Material: Application Access Token")),
    "app.mailbox_sweep": (("T1114.002", "Email Collection: Remote Email Collection"),),
    "mail.mass_send": (("T1534", "Internal Spearphishing"),),
    "mail.cover_up": (("T1070.008", "Indicator Removal: Clear Mailbox Data"),),
    "mail.payroll_change": (("T1657", "Financial Theft"),),
    "copilot.recon": (("T1213", "Data from Information Repositories"),),
    "mail.direct_send_spoof": (("T1672", "Email Spoofing"),),
    "web.phishing_click": (("T1566.002", "Phishing: Spearphishing Link"),),
    "pivot.shared_infrastructure": (("T1078.004", "Valid Accounts: Cloud Accounts"),),
}
SCORE = {"high": 3, "medium": 2, "low": 1}
COLOR = {3: "#e5484d", 2: "#f5a524", 1: "#8fb4ff"}


def techniques(case: dict[str, Any]) -> list[dict[str, Any]]:
    """Every technique the case shows, with the strongest severity, the detections and the accounts behind it."""
    found: dict[str, dict[str, Any]] = {}
    for finding in case.get("findings", []):
        for technique_id, name in TECHNIQUES.get(finding["detection"], ()):
            entry = found.setdefault(technique_id, {"id": technique_id, "name": name, "score": 0, "detections": [],
                                                    "accounts": [], "first_seen": finding["timestamp"], "findings": 0})
            entry["score"] = max(entry["score"], SCORE.get(finding["severity"], 1))
            entry["findings"] += 1
            entry["first_seen"] = min(entry["first_seen"], finding["timestamp"])
            if finding["detection"] not in entry["detections"]:
                entry["detections"].append(finding["detection"])
            if finding.get("user") and finding["user"] not in entry["accounts"]:
                entry["accounts"].append(finding["user"])
    return sorted(found.values(), key=lambda t: (t["first_seen"], t["id"]))


def navigator_layer(case: dict[str, Any]) -> dict[str, Any]:
    """An ATT&CK Navigator layer (format 4.5): score 3 high, 2 medium, 1 low."""
    domain = ", ".join(case.get("scope", {}).get("tenant_domains", [])) or case.get("scope", {}).get("evidence_root", "case")
    return {
        "name": f"Case Zero: {domain}"[:120],
        "versions": {"layer": "4.5", "navigator": "5.1.0"},
        "domain": "enterprise-attack",
        "description": f"{case.get('verdict_text', '')}. Case fingerprint {case.get('case_sha256', '')}.",
        "sorting": 3,
        "hideDisabled": False,
        "techniques": [
            {
                "techniqueID": t["id"],
                "score": t["score"],
                "color": COLOR[t["score"]],
                "enabled": True,
                "showSubtechniques": "." in t["id"],
                "comment": f"{t['findings']} finding(s): {', '.join(t['detections'])}. First seen {t['first_seen']}."[:500],
                "metadata": [{"name": "accounts", "value": ", ".join(t["accounts"])[:300]}],
            }
            for t in techniques(case)
        ],
        "gradient": {"colors": ["#8fb4ff", "#f5a524", "#e5484d"], "minValue": 1, "maxValue": 3},
        "legendItems": [{"label": "High severity", "color": COLOR[3]}, {"label": "Medium", "color": COLOR[2]},
                        {"label": "Low", "color": COLOR[1]}],
        "metadata": [{"name": "generator", "value": "case-zero"}],
    }


def layer_json(case: dict[str, Any]) -> str:
    return json.dumps(navigator_layer(case), indent=2, ensure_ascii=False) + "\n"
