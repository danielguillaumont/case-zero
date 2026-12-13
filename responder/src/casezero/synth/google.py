"""Synthetic Google Workspace tenant: two weeks of Reports API activity.

The same office as the Microsoft 365 tenant, on Google Workspace: daily logins
from the office and home, the odd mistyped password, a business trip, a
popular scheduling app with Gmail access that most of the office uses, and
routine recovery-detail updates. Scenarios add one attack on top:

* ``gws_aitm``: adversary-in-the-middle phishing. The kit logs in from
  attacker infrastructure with the user's relayed second factor, then turns on
  out-of-domain forwarding and often changes the recovery phone. Google
  sometimes notices the replayed cookie and signs the user out.
* ``gws_oauth``: consent phishing. The user, from their usual place,
  authorizes an unknown app with full Gmail access, and the app reads the
  mailbox from attacker infrastructure.

Records are written in the Reports API ``activities.list`` shape, one JSON
array per application, under ``evidence/GoogleWorkspace/``.
"""

from __future__ import annotations

import hashlib
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from casezero.synth.tenant import ALL_IP_CONTEXT, DAYS, HOME_IPS, OFFICE_IP, START, TRIP_IP, USERS

DOMAIN = "harbourview-dental.example"
CUSTOMER_ID = "C0synth01"
GOOGLE_SCENARIOS = ("gws_clean", "gws_aitm", "gws_oauth")

POPULAR_APP = ("Calendly Mail Assistant", "100000000001-calendly.apps.googleusercontent.com",
               ["https://www.googleapis.com/auth/gmail.readonly", "https://www.googleapis.com/auth/calendar"])
BENIGN_APPS = [
    ("Zoom", "100000000002-zoom.apps.googleusercontent.com", ["https://www.googleapis.com/auth/calendar"]),
    ("Slack", "100000000003-slack.apps.googleusercontent.com", ["openid", "email", "profile"]),
]
FORWARD_TARGETS = ["ap-remittance@ledger-mail.example", "accounts.harbourview@freemail.example",
                   "invoice-desk@remit-pay.example", "billing.harbourview@securemail.example"]
EVIL_APPS = [("Mail Sync Pro", "900000000001-mailsync.apps.googleusercontent.com"),
             ("DocuView Secure", "900000000002-docuview.apps.googleusercontent.com"),
             ("Invoice Viewer", "900000000003-invoiceview.apps.googleusercontent.com")]


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


class GoogleTenant:
    def __init__(self, rng: random.Random) -> None:
        self.rng = rng
        self.records: dict[str, list[dict[str, Any]]] = {"login": [], "user_accounts": [], "token": []}
        self.malicious: dict[str, list[str]] = {"google_login": [], "google_audit": []}
        self.benign_controls: dict[str, list[str]] = {"google_login": [], "google_audit": []}
        self.ip_context: dict[str, dict[str, Any]] = dict(ALL_IP_CONTEXT)

    def activity(self, app: str, when: datetime, actor: str, ip: str | None, kind: str, name: str,
                 params: dict[str, Any], label: str | None = None) -> str:
        qualifier = str(self.rng.getrandbits(62))
        parameters = []
        for key, value in params.items():
            if isinstance(value, bool):
                parameters.append({"name": key, "boolValue": value})
            elif isinstance(value, list):
                parameters.append({"name": key, "multiValue": value})
            else:
                parameters.append({"name": key, "value": str(value)})
        record: dict[str, Any] = {
            "kind": "audit#activity",
            "id": {"time": _iso(when), "uniqueQualifier": qualifier, "applicationName": app, "customerId": CUSTOMER_ID},
            "actor": {"email": actor, "profileId": str(int(hashlib.sha256(actor.encode()).hexdigest()[:15], 16)), "callerType": "USER"},
            "events": [{"type": kind, "name": name, "parameters": parameters}],
        }
        if ip:
            record["ipAddress"] = ip
            context = self.ip_context.get(ip)
            if context:
                record["networkInfo"] = {"ipAsn": [context["asn"]], "regionCode": context["country"]}
        self.records[app].append(record)
        bucket = "google_login" if app == "login" else "google_audit"
        if label == "malicious":
            self.malicious[bucket].append(qualifier)
        elif label == "benign_control":
            self.benign_controls[bucket].append(qualifier)
        return qualifier

    def login(self, when: datetime, user: str, ip: str, *, ok: bool = True, methods: list[str] | None = None,
              label: str | None = None) -> str:
        params: dict[str, Any] = {"login_type": "google_password",
                                  "login_challenge_method": methods or ["password"]}
        if ok:
            params["is_suspicious"] = False
        return self.activity("login", when, user, ip, "login", "login_success" if ok else "login_failure", params, label)

    def grant(self, when: datetime, user: str, ip: str, app: tuple[str, str, list[str]], label: str | None = None) -> str:
        name, client, scopes = app
        return self.activity("token", when, user, ip, "auth", "authorize",
                             {"app_name": name, "client_id": client, "client_type": "WEB", "scope": scopes}, label)


def _benign(tenant: GoogleTenant) -> dict[str, Any]:
    rng = tenant.rng
    users = [f"{handle}@{DOMAIN}" for handle, _ in USERS]
    profiles = {u: {"home_ip": rng.choice(HOME_IPS), "mfa": rng.random() < 0.7} for u in users}
    traveller = users[3]
    popular_users = rng.sample(users, 5)
    weekdays = [d for d in range(DAYS) if (START + timedelta(days=d)).weekday() < 5]
    grant_day = {u: rng.choice(weekdays) for u in popular_users}
    for day in range(DAYS):
        date = START + timedelta(days=day)
        weekend = date.weekday() >= 5
        for user, profile in profiles.items():
            if weekend and (rng.random() < 0.8 or grant_day.get(user) == day):
                continue
            on_trip = user == traveller and day in (7, 8)
            ip = TRIP_IP if on_trip else OFFICE_IP if rng.random() < 0.7 else profile["home_ip"]
            start = date + timedelta(hours=13, minutes=rng.randint(0, 90))
            methods = ["password", "google_authenticator"] if profile["mfa"] else ["password"]
            if rng.random() < 0.07:
                tenant.login(start - timedelta(minutes=2), user, ip, ok=False, methods=["password"],
                             label="benign_control")
            tenant.login(start, user, ip, methods=methods, label="benign_control" if on_trip else None)
            if rng.random() < 0.5:
                tenant.login(start + timedelta(hours=rng.randint(3, 8)), user, profile["home_ip"], methods=methods)
            if grant_day.get(user) == day:
                tenant.grant(start + timedelta(minutes=rng.randint(5, 300)), user, ip, POPULAR_APP, "benign_control")
            if rng.random() < 0.04:
                tenant.grant(start + timedelta(minutes=rng.randint(5, 300)), user, ip, rng.choice(BENIGN_APPS))
            if rng.random() < 0.01:
                tenant.activity("user_accounts", start + timedelta(minutes=rng.randint(5, 300)), user, ip,
                                "recovery_info_change", "recovery_phone_edit", {}, "benign_control")
    return {"users": users, "profiles": profiles, "traveller": traveller}


def _attacker_ip(tenant: "GoogleTenant", variant: random.Random | None) -> tuple[str, str]:
    """The attacker's address: a fixed one, or a fresh one with its own network drawn from the variant stream."""
    from casezero.synth.variants import COUNTRIES, HOSTING_ORGS, RESIDENTIAL_ORGS

    fixed = "192.0.2.10"
    if variant is None:
        return fixed, fixed
    ip = f"198.{variant.choice((18, 19))}.{variant.randint(0, 255)}.{variant.randint(1, 254)}"
    hosting = variant.random() < 2 / 3
    tenant.ip_context[ip] = {"asn": variant.randint(64600, 65000),
                             "org": variant.choice(HOSTING_ORGS if hosting else RESIDENTIAL_ORGS),
                             "country": variant.choice(COUNTRIES), "hosting": hosting}
    return fixed, ip


def _aitm(tenant: GoogleTenant, victim: str, context: dict[str, Any], shape: random.Random,
          variant: random.Random | None) -> dict[str, Any]:
    fixed, ip = _attacker_ip(tenant, variant)
    day = shape.randint(4, DAYS - 3)
    when = START + timedelta(days=day, hours=shape.randint(0, 23), minutes=shape.randint(0, 59))
    methods = ["password", shape.choice(["google_authenticator", "idv_preregistered_phone", "internal_two_factor"])]
    tenant.login(when, victim, ip, methods=methods, label="malicious")
    target = variant.choice(FORWARD_TARGETS) if variant else FORWARD_TARGETS[0]
    forward_at = when + timedelta(minutes=shape.randint(4, 40))
    tenant.activity("user_accounts", forward_at, victim, ip, "email_forwarding_change", "email_forwarding_out_of_domain",
                    {"email_forwarding_destination_address": target}, "malicious")
    steps = ["login", "forwarding"]
    if shape.random() < 0.5:
        tenant.activity("user_accounts", forward_at + timedelta(minutes=shape.randint(1, 15)), victim, ip,
                        "recovery_info_change", "recovery_phone_edit", {}, "malicious")
        steps.append("recovery_phone")
    if shape.random() < 0.4:
        tenant.activity("login", when + timedelta(hours=shape.randint(1, 20)), victim, None, "account_warning",
                        "user_signed_out_due_to_suspicious_session_cookie", {"affected_email_address": victim},
                        "malicious")
        steps.append("cookie_warning")
    if shape.random() < 0.5:  # the kit comes back the next day
        tenant.login(when + timedelta(days=1, minutes=shape.randint(0, 600)), victim, ip, methods=methods,
                     label="malicious")
        steps.append("return")
    attack = {"technique": "adversary-in-the-middle phishing (Google Workspace)", "attacker_ips": [ip],
              "forward_to": target, "steps": steps, "start": _iso(when)}
    if variant:
        attack["variant"] = {"ip_map": {fixed: ip}, "forward_to": target}
    return attack


def _oauth(tenant: GoogleTenant, victim: str, context: dict[str, Any], shape: random.Random,
           variant: random.Random | None) -> dict[str, Any]:
    fixed, ip = _attacker_ip(tenant, variant)
    name, client = variant.choice(EVIL_APPS) if variant else EVIL_APPS[0]
    day = shape.randint(3, DAYS - 3)
    when = START + timedelta(days=day, hours=shape.randint(13, 22), minutes=shape.randint(0, 59))
    home = context["profiles"][victim]["home_ip"]
    tenant.grant(when, victim, home, (name, client, ["https://mail.google.com/", "openid", "email"]), "malicious")
    for hour in range(shape.randint(3, 8)):
        tenant.activity("token", when + timedelta(minutes=10 + hour * shape.randint(20, 90)), victim, ip, "auth",
                        "activity", {"app_name": name, "client_id": client, "client_type": "WEB", "api_name": "gmail",
                                     "method_name": shape.choice(["gmail.users.messages.list",
                                                                  "gmail.users.messages.get"])}, "malicious")
    attack = {"technique": "OAuth consent phishing (Google Workspace)", "attacker_ips": [ip], "app": name,
              "client_id": client, "start": _iso(when)}
    if variant:
        attack["variant"] = {"ip_map": {fixed: ip}, "app": name}
    return attack


ATTACKS = {"gws_aitm": _aitm, "gws_oauth": _oauth}


def generate(scenario: str, seed: int, out: Path, randomize: bool = False) -> dict[str, Any]:
    if scenario not in GOOGLE_SCENARIOS:
        raise ValueError(f"Unknown Google scenario {scenario!r}.")
    tenant = GoogleTenant(random.Random(f"{scenario}:{seed}"))
    context = _benign(tenant)
    victims = [u for u in context["users"] if u != context["traveller"]]
    victim = tenant.rng.choice(victims)
    shape = random.Random(f"shape:{scenario}:{seed}")
    variant = random.Random(f"variant:{scenario}:{seed}") if randomize else None
    attack = ATTACKS[scenario](tenant, victim, context, shape, variant) if scenario in ATTACKS else None
    folder = out / "evidence" / "GoogleWorkspace"
    folder.mkdir(parents=True, exist_ok=True)
    for app, records in tenant.records.items():
        records.sort(key=lambda r: (r["id"]["time"], r["id"]["uniqueQualifier"]))
        (folder / f"{app}.json").write_text(json.dumps(records, indent=1) + "\n", encoding="utf-8")
    truth = {
        "generator": "case-zero-synth/google-v1",
        "scenario": scenario,
        "seed": seed,
        "tenant_domain": DOMAIN,
        "window": {"start": _iso(START), "end": _iso(START + timedelta(days=DAYS))},
        "compromised": attack is not None,
        "victim": victim if attack else None,
        "attack": attack,
        "malicious_record_ids": tenant.malicious,
        "benign_control_record_ids": tenant.benign_controls,
        "counts": {"google_login": len(tenant.records["login"]),
                   "google_audit": len(tenant.records["user_accounts"]) + len(tenant.records["token"])},
        "ip_context": tenant.ip_context,
    }
    (out / "ground_truth.json").write_text(json.dumps(truth, indent=2) + "\n", encoding="utf-8")
    return truth
