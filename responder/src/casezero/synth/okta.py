"""Synthetic Okta System Log for a Microsoft 365 tenant that federates to Okta.

Every interactive Microsoft 365 sign-in in the synthetic tenant starts at Okta:
a session, an Okta Verify push approved, and single sign-on to Microsoft
Office 365. The ``okta_push`` scenario adds the attack as Okta sees it: a run
of denied pushes, the one the user approved, sometimes a factor the attacker
enrolls, and the federated session that the Entra and mailbox records follow.
"""

from __future__ import annotations

import json
import random
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from casezero.parsers.okta import COUNTRIES

NAMES = {code: name.title() for name, code in sorted(COUNTRIES.items(), reverse=True)}
NAMES.update({"US": "United States", "GB": "United Kingdom", "CA": "Canada"})
INTERACTIVE_APPS = {"OfficeHome", "Microsoft Office"}


def _parse(stamp: str) -> datetime:
    return datetime.strptime(stamp.rstrip("Z")[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%S.000Z")


class OktaLog:
    def __init__(self, rng: random.Random, ip_context: dict[str, dict[str, Any]]) -> None:
        self.rng, self.ip_context = rng, ip_context
        self.records: list[dict[str, Any]] = []
        self.malicious: list[str] = []
        self.benign_controls: list[str] = []

    def event(self, when: datetime, event_type: str, user: str, ip: str, agent: str, *, result: str = "SUCCESS",
              reason: str | None = None, factor: str | None = None, session: str | None = None,
              app: str | None = None, message: str = "", label: str | None = None, device: str | None = None) -> str:
        record_id = str(uuid.UUID(int=self.rng.getrandbits(128), version=4))
        context = self.ip_context.get(ip, {})
        debug: dict[str, Any] = {"requestUri": "/api/v1/authn"}
        if factor:
            debug["factor"] = factor
        record = {
            "uuid": record_id, "published": _iso(when), "eventType": event_type, "version": "0", "severity": "INFO",
            "legacyEventType": None, "displayMessage": message or event_type,
            "actor": {"id": "00u" + user.split("@")[0].replace(".", "")[:17], "type": "User", "alternateId": user,
                      "displayName": user.split("@")[0].replace(".", " ").title()},
            "client": {"userAgent": {"rawUserAgent": agent, "os": "Windows 10" if "Windows" in agent else "Unknown",
                                     "browser": "CHROME" if "Chrome" in agent else "UNKNOWN"},
                       "zone": "null", "device": "Computer", "ipAddress": ip,
                       "geographicalContext": {"city": None, "country": NAMES.get(context.get("country"), None)}},
            "outcome": {"result": result, "reason": reason},
            "securityContext": {"asNumber": context.get("asn"), "asOrg": context.get("org"), "isp": context.get("org"),
                                "domain": None, "isProxy": False},
            "debugContext": {"debugData": debug},
            "authenticationContext": {"externalSessionId": session or "", "credentialType": None},
            "transaction": {"type": "WEB", "id": record_id[:20]},
            "target": [{"type": "AppInstance", "displayName": app}] if app else [],
        }
        if device:  # Okta Verify registered device (LogEvent "device"), present only on the user's own machine
            record["device"] = {"id": device, "name": "Workstation", "os_platform": "WINDOWS", "managed": True}
        self.records.append(record)
        if label == "malicious":
            self.malicious.append(record_id)
        elif label == "benign_control":
            self.benign_controls.append(record_id)
        return record_id

    def login(self, when: datetime, user: str, ip: str, agent: str, label: str | None = None,
              device: str | None = None) -> None:
        session = "102" + uuid.UUID(int=self.rng.getrandbits(128)).hex[:22]
        self.event(when - timedelta(seconds=40), "system.push.send_factor_verify_push", user, ip, agent,
                   factor="OKTA_VERIFY_PUSH", label=label)
        self.event(when - timedelta(seconds=20), "user.authentication.auth_via_mfa", user, ip, agent,
                   factor="OKTA_VERIFY_PUSH", session=session, label=label)
        self.event(when - timedelta(seconds=10), "user.session.start", user, ip, agent, session=session, label=label,
                   device=device)
        self.event(when, "user.authentication.sso", user, ip, agent, session=session, app="Microsoft Office 365",
                   label=label, device=device)


def build(signins: list[dict[str, Any]], attack: dict[str, Any] | None, ip_context: dict[str, dict[str, Any]],
          rng: random.Random) -> OktaLog:
    log = OktaLog(rng, ip_context)
    malicious = set((attack or {}).get("federated_signins", []))
    denied_once = False
    for record in signins:
        if record["id"] in malicious or not record.get("isInteractive") or record.get("appDisplayName") not in INTERACTIVE_APPS:
            continue
        when, user, ip, agent = _parse(record["createdDateTime"]), record["userPrincipalName"], record["ipAddress"], record["userAgent"]
        if record["status"]["errorCode"]:
            log.event(when, "user.session.start", user, ip, agent, result="FAILURE", reason="INVALID_CREDENTIALS",
                      label="benign_control")
            continue
        if not denied_once and rng.random() < 0.02:  # a push denied by mistake, then approved
            denied_once = True
            log.event(when - timedelta(minutes=1), "user.mfa.okta_verify.deny_push", user, ip, agent, result="FAILURE",
                      reason="INVALID_CREDENTIALS", factor="OKTA_VERIFY_PUSH", label="benign_control")
        log.login(when, user, ip, agent, device=(record.get("deviceDetail") or {}).get("deviceId") or None)
    if attack:
        signin = next(r for r in signins if r["id"] == attack["federated_signins"][0])
        when, user, ip, agent = _parse(signin["createdDateTime"]), signin["userPrincipalName"], signin["ipAddress"], signin["userAgent"]
        pushes = attack["okta"]["denied_pushes"]
        start = when - timedelta(minutes=pushes + 2)
        for n in range(pushes):
            at = start + timedelta(minutes=n, seconds=rng.randint(0, 20))
            log.event(at, "system.push.send_factor_verify_push", user, ip, agent, factor="OKTA_VERIFY_PUSH",
                      label="malicious")
            log.event(at + timedelta(seconds=25), "user.mfa.okta_verify.deny_push", user, ip, agent, result="FAILURE",
                      reason="INVALID_CREDENTIALS", factor="OKTA_VERIFY_PUSH", label="malicious")
        log.login(when, user, ip, agent, label="malicious")
        if attack["okta"]["factor"]:
            log.event(when + timedelta(minutes=6), "user.mfa.factor.activate", user, ip, agent,
                      factor=attack["okta"]["factor"], label="malicious")
    log.records.sort(key=lambda r: (r["published"], r["uuid"]))
    return log


def write(log: OktaLog, evidence: Path) -> None:
    folder = evidence / "Okta"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "SystemLog.json").write_text(json.dumps(log.records, indent=1) + "\n", encoding="utf-8")
