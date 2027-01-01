"""Prove the cleanup: re-check a closed case against logs collected after remediation.

``case-zero verify case.json <fresh evidence>`` answers, with evidence:

* was every persistence item the attacker set up removed?
* were sessions revoked and the password reset after the last attacker activity?
* has any attacker IP or app been seen again since?
* does a fresh triage of the new logs show new attacker activity?

Each check is pass, fail or unknown. Unknown means the new logs cannot show
it either way (for example the Entra audit log was not exported), which is
reported as such and never counted as a pass.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from casezero import __version__
from casezero.evidence import open_evidence
from casezero.ingest import ingest
from casezero.model import Event, Source, parse_timestamp
from casezero.triage import analyze

SESSION_REVOKE = {"invalidate all refresh tokens for a user", "revoke user sessions", "revokesigninsessions"}
PASSWORD_RESET = {"reset user password", "change user password", "reset password (by admin)", "update user password",
                  "change password (self-service)", "reset password (self-service)"}
MFA_REMOVED = {"user deleted security info", "admin deleted security info", "delete user authentication method",
               "user deleted all security info"}
CONSENT_REMOVED = {"remove delegated permission grant", "remove oauth2permissiongrant", "remove service principal",
                   "remove app role assignment from service principal", "remove app role assignment from user"}
APP_CREDENTIAL_REMOVED = {"remove service principal credentials", "remove owner from application",
                          "remove owner from service principal", "delete application", "remove service principal"}
SHARING_REMOVED = {"anonymouslinkremoved", "sharinglinkdeleted", "sharingrevoked", "securelinkdeleted", "removedfromsecurelink"}
PERMISSION_REMOVED = {"remove-mailboxpermission", "remove-recipientpermission", "remove-mailboxfolderpermission",
                      "removefolderpermissions"}

STATUSES = ("pass", "fail", "unknown")


@dataclass
class Check:
    account: str
    check: str
    status: str
    detail: str
    evidence: list[str]

    def to_json(self) -> dict[str, Any]:
        return {"account": self.account, "check": self.check, "status": self.status, "detail": self.detail,
                "evidence": self.evidence}


def _iso(moment: datetime | None) -> str | None:
    return moment.isoformat().replace("+00:00", "Z") if moment else None


def _params(event: Event) -> dict[str, str]:
    return {str(k).lower(): str(v) for k, v in (event.details.get("parameters") or {}).items()}


def _targets_text(event: Event) -> str:
    return json.dumps(event.details.get("targets") or [], default=str).lower()


def _about(event: Event, user: str) -> bool:
    """True when the event was done by or to ``user``."""
    return event.user == user or user in _targets_text(event) or user in json.dumps(_params(event)).lower()


def verify(case: dict[str, Any], evidence: Path) -> dict[str, Any]:
    if case.get("schema_version") is None:
        raise ValueError("case.json has no schema_version: re-run the triage with Case Zero 4.0 or later")
    with open_evidence(evidence) as root:
        ingested = ingest(root)
    events = ingested.events
    present = {e.source for e in events}
    fresh = analyze(ingested)

    accounts = [a for a in case["accounts"] if a["verdict"] in ("confirmed", "likely") and a["user"]
                and not a["user"].startswith(("host:", "app:"))]
    indicators = case.get("blast_radius", {}).get("indicators", {})
    attacker_ips = set(indicators.get("ips", [])) | {ip for a in accounts for ip in a["attacker_ips"]}
    attacker_apps = {a.lower() for a in indicators.get("oauth_app_ids", [])}
    checks: list[Check] = []

    for account in accounts:
        user = account["user"]
        last_attack = parse_timestamp(account.get("last_attacker_activity")) if account.get("last_attacker_activity") else None
        after = [e for e in events if last_attack is None or e.timestamp > last_attack]
        audit_after = [e for e in after if e.source is Source.ENTRA_AUDIT and _about(e, user)]
        ual_after = [e for e in after if e.source is Source.UNIFIED_AUDIT_LOG and _about(e, user)]

        checks.append(_audit_check(user, "Sessions and refresh tokens revoked", audit_after, SESSION_REVOKE, present,
                                   "Stolen tokens keep working until sessions are revoked."))
        checks.append(_audit_check(user, "Password reset", audit_after, PASSWORD_RESET, present,
                                   "The attacker may still know the password."))

        items = [f for f in case["findings"] if f["user"] == user and f["severity"] in ("high", "medium")
                 and (f["phase"] in ("persistence", "privilege_escalation") or f["detection"] == "files.anonymous_sharing")]
        for item in items:
            state = [e for e in events if e.source is Source.MAILBOX_STATE]
            checks.append(_persistence_check(user, item, audit_after, ual_after, present, state))

        returned = [e for e in after if e.user == user and e.success is not False
                    and (e.ip in attacker_ips or str(e.details.get("app_id") or "").lower() in attacker_apps)]
        if returned:
            checks.append(Check(user, "No attacker activity since the incident", "fail",
                                f"{len(returned)} event(s) from attacker infrastructure after {_iso(last_attack)}, "
                                f"first at {_iso(returned[0].timestamp)} from {returned[0].ip or returned[0].details.get('app_id')}.",
                                [e.event_id for e in returned][:20]))
        else:
            checks.append(Check(user, "No attacker activity since the incident", "pass" if after else "unknown",
                                "None of the attacker's IPs or apps appear in the new logs for this account."
                                if after else "The new logs hold nothing after the last attacker activity.", []))

    # A fresh triage catches what the old case could not know about: new
    # persistence, a new IP, another account. Only activity after the old
    # incident counts, so re-exported incident days do not fail the check.
    case_end = max((parse_timestamp(a["last_attacker_activity"]) for a in accounts if a.get("last_attacker_activity")),
                   default=None)
    new = [f for f in fresh["findings"] if f["severity"] == "high"
           and (case_end is None or parse_timestamp(f["timestamp"]) > case_end)]
    checks.append(Check(
        "tenant", "No new high-severity findings since the incident", "fail" if new else "pass",
        "; ".join(f"{f['user']}: {f['title']}" for f in new[:5]) if new else
        "A fresh triage of the new logs finds no high-severity activity after the incident.",
        [i for f in new for i in f["evidence"][:3]][:20],
    ))

    counts = {status: sum(1 for c in checks if c.status == status) for status in STATUSES}
    result = {
        "schema_version": "1.0",
        "tool": {"name": "case-zero", "version": __version__},
        "case_sha256": case.get("case_sha256"),
        "evidence": {"root": Path(ingested.root).name, "events": len(events),
                     "first_event": _iso(events[0].timestamp) if events else None,
                     "last_event": _iso(events[-1].timestamp) if events else None,
                     "sources": sorted(s.value for s in present)},
        "status": "fail" if counts["fail"] else "unknown" if counts["unknown"] else "pass",
        "counts": counts,
        "checks": [c.to_json() for c in checks],
        "records": {e.event_id: e.to_json() for e in events
                    if e.event_id in {i for c in checks for i in c.evidence}},
    }
    result["verify_sha256"] = hashlib.sha256(
        json.dumps(result, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")).hexdigest()
    return result


def _audit_check(user: str, name: str, events: list[Event], operations: set[str], present: set[Source], why: str) -> Check:
    hits = [e for e in events if e.operation.lower() in operations]
    if hits:
        return Check(user, name, "pass", f"{hits[0].operation} at {_iso(hits[0].timestamp)}.", [hits[0].event_id])
    if Source.ENTRA_AUDIT not in present:
        return Check(user, name, "unknown", "No Entra audit log in the new evidence, so this cannot be checked.", [])
    return Check(user, name, "fail", f"Not seen after the last attacker activity. {why}", [])


def _persistence_check(user: str, item: dict[str, Any], audit: list[Event], ual: list[Event], present: set[Source],
                       state: list[Event] | None = None) -> Check:
    detection, facts = item["detection"], item["facts"]
    label = f"Removed: {item['title']}"
    exported = {e.details.get("kind") for e in state or []}
    state = [e for e in state or [] if e.user == user]
    if "inbox_rule" in exported and detection in ("mailbox.suspicious_inbox_rule", "mailbox.rule_in_place"):
        # A configuration export is direct proof: the rule is either still there or gone.
        name = (facts.get("rule_name") or "").lower()
        still = [e for e in state if e.details.get("kind") == "inbox_rule" and (e.details.get("rule_name") or "").lower() == name
                 and e.details.get("enabled") is not False]
        if still:
            return Check(user, f"Removed: inbox rule '{facts.get('rule_name')}'", "fail",
                         "Still configured on the mailbox in the new configuration export.", [still[0].event_id])
        return Check(user, f"Removed: inbox rule '{facts.get('rule_name')}'", "pass",
                     "Not in the mailbox's inbox rules in the new configuration export.", [e.event_id for e in state[:1]])
    if exported & {"mailbox", "mailbox_forwarding"} and detection in ("mailbox.external_forwarding", "mailbox.forwarding_in_place"):
        target = (facts.get("forward_to") or "").lower().removeprefix("smtp:")
        still = [e for e in state if e.details.get("kind") == "mailbox_forwarding" and target in e.details.get("forward_to", [])]
        if still:
            return Check(user, f"Removed: forwarding to {facts.get('forward_to')}", "fail",
                         "Still set on the mailbox in the new configuration export.", [still[0].event_id])
        return Check(user, f"Removed: forwarding to {facts.get('forward_to')}", "pass",
                     "No forwarding to it in the new configuration export.", [e.event_id for e in state[:1]])
    if detection in ("mailbox.suspicious_inbox_rule", "mailbox.rule_in_place"):
        name = (facts.get("rule_name") or "").lower()
        def same_rule(e: Event) -> bool:
            params = _params(e)
            identity = (params.get("identity") or str(e.details.get("object_id") or "")).lower()
            return bool(name) and (identity == name or identity.endswith("\\" + name) or params.get("name", "").lower() == name)

        hits = [e for e in ual if e.operation.lower() in ("remove-inboxrule", "disable-inboxrule") and same_rule(e)]
        return _found(user, f"Removed: inbox rule '{facts.get('rule_name')}'", hits, Source.UNIFIED_AUDIT_LOG, present)
    if detection in ("mailbox.external_forwarding", "mailbox.forwarding_in_place"):
        def clears_forwarding(e: Event) -> bool:
            params = _params(e)
            values = [params[k] for k in ("forwardingsmtpaddress", "forwardingaddress") if k in params]
            return bool(values) and all(v.strip("$ ").lower() in ("", "null", "none") for v in values)

        hits = [e for e in ual if e.operation.lower() == "set-mailbox" and clears_forwarding(e)]
        return _found(user, f"Removed: forwarding to {facts.get('forward_to')}", hits, Source.UNIFIED_AUDIT_LOG, present)
    if detection == "mailbox.permission_granted":
        hits = [e for e in ual if e.operation.lower() in PERMISSION_REMOVED]
        return _found(user, label, hits, Source.UNIFIED_AUDIT_LOG, present)
    if detection == "files.anonymous_sharing":
        hits = [e for e in ual if e.operation.lower() in SHARING_REMOVED]
        return _found(user, "Removed: sharing links", hits, Source.UNIFIED_AUDIT_LOG, present)
    operations = {"identity.mfa_method_added": MFA_REMOVED, "identity.oauth_consent": CONSENT_REMOVED,
                  "identity.app_credential_added": APP_CREDENTIAL_REMOVED}.get(detection)
    if operations:
        hits = [e for e in audit if e.operation.lower() in operations]
        name = {"identity.oauth_consent": f"Removed: consent to '{facts.get('app')}'",
                "identity.app_credential_added": f"Removed: credentials on '{facts.get('app')}'"}.get(detection, label)
        return _found(user, name, hits, Source.ENTRA_AUDIT, present)
    return Check(user, label, "unknown", "Check this one by hand: Case Zero has no automatic check for it yet.",
                 item["evidence"][:3])


def _found(user: str, name: str, hits: list[Event], source: Source, present: set[Source]) -> Check:
    if hits:
        return Check(user, name, "pass", f"{hits[0].operation} at {_iso(hits[0].timestamp)}.", [hits[0].event_id])
    if source not in present:
        return Check(user, name, "unknown", f"No {source.value} log in the new evidence, so this cannot be checked.", [])
    return Check(user, name, "fail", "No removal found in the new logs after the last attacker activity.", [])
