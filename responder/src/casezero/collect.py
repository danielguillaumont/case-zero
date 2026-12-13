"""Collect the three log sources straight from Microsoft Graph, read-only.

``case-zero collect`` signs in with the device code flow (the technician
approves on any browser, MFA included), pulls Entra sign-ins (interactive,
non-interactive and service principal), Entra audit logs and the Unified Audit Log for a time window, and writes them in the
same layout ``case-zero triage`` reads. Nothing is ever written to the tenant.

Notes that matter during an incident:

* The Unified Audit Log comes from the Graph audit log query API, which runs
  as an asynchronous search. Microsoft documents it as v1.0, but in practice
  only the beta endpoint answers in many tenants, so beta is tried first.
* Pagination of large audit queries has been reported to return slightly
  different record sets between runs. Records are de-duplicated on ingest,
  and ``collection.json`` records the counts so a second run can be compared.
* Only standard library HTTP is used, so the tool runs on a locked-down
  technician laptop without installing an SDK.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from casezero import __version__
from casezero.posture import CONFIG_FOLDER

GRAPH = "https://graph.microsoft.com"
LOGIN = "https://login.microsoftonline.com"
# Microsoft Graph Command Line Tools: the public client most IR tooling uses,
# so no app registration is needed. Override with --client-id.
DEFAULT_CLIENT_ID = "14d82eec-204b-4c2f-b7e8-296a70dab67e"
SCOPES = ("AuditLog.Read.All", "Directory.Read.All", "AuditLogsQuery.Read.All", "MailboxSettings.Read", "Policy.Read.All")
MAX_MAILBOXES = 5000
MAX_PAGES = 5000
USER_AGENT = f"case-zero/{__version__}"


class CollectError(RuntimeError):
    pass


# An HTTP function: (method, url, headers, body) -> (status, headers, body bytes).
Transport = Callable[[str, str, dict[str, str], bytes | None], tuple[int, dict[str, str], bytes]]


def urllib_transport(method: str, url: str, headers: dict[str, str], body: bytes | None) -> tuple[int, dict[str, str], bytes]:
    request = urllib.request.Request(url, data=body, method=method, headers={"User-Agent": USER_AGENT, **headers})
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            return response.status, {k.lower(): v for k, v in response.headers.items()}, response.read()
    except urllib.error.HTTPError as error:
        return error.code, {k.lower(): v for k, v in error.headers.items()}, error.read()


def _json(body: bytes) -> dict[str, Any]:
    try:
        data = json.loads(body.decode("utf-8") or "{}")
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CollectError(f"Unexpected non-JSON response: {body[:200]!r}") from exc
    return data if isinstance(data, dict) else {}


# --------------------------------------------------------------------- sign-in


def device_code_token(
    tenant: str,
    client_id: str,
    transport: Transport,
    prompt: Callable[[str], None] = print,
    sleep: Callable[[float], None] = time.sleep,
) -> str:
    scope = " ".join([f"{GRAPH}/{s}" for s in SCOPES] + ["offline_access"])
    form = urllib.parse.urlencode({"client_id": client_id, "scope": scope}).encode()
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    status, _, body = transport("POST", f"{LOGIN}/{tenant}/oauth2/v2.0/devicecode", headers, form)
    data = _json(body)
    if status != 200:
        raise CollectError(f"Device code request failed: {data.get('error_description') or data}")
    prompt(data.get("message") or f"Go to {data['verification_uri']} and enter {data['user_code']}")

    interval = int(data.get("interval", 5))
    deadline = time.monotonic() + int(data.get("expires_in", 900))
    poll = urllib.parse.urlencode(
        {"grant_type": "urn:ietf:params:oauth:grant-type:device_code", "client_id": client_id, "device_code": data["device_code"]}
    ).encode()
    while time.monotonic() < deadline:
        sleep(interval)
        status, _, body = transport("POST", f"{LOGIN}/{tenant}/oauth2/v2.0/token", headers, poll)
        token = _json(body)
        if status == 200 and token.get("access_token"):
            return token["access_token"]
        error = token.get("error")
        if error == "authorization_pending":
            continue
        if error == "slow_down":
            interval += 5
            continue
        raise CollectError(f"Sign-in failed: {token.get('error_description') or error}")
    raise CollectError("Sign-in timed out before the code was approved.")


# ---------------------------------------------------------------------- client


@dataclass
class Graph:
    token: str
    transport: Transport
    sleep: Callable[[float], None] = time.sleep
    requests: int = 0

    def call(self, method: str, url: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        headers = {"Authorization": f"Bearer {self.token}", "Accept": "application/json"}
        payload = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            payload = json.dumps(body).encode()
        for attempt in range(6):
            self.requests += 1
            status, response_headers, raw = self.transport(method, url, headers, payload)
            if status in (429, 503, 504):
                wait = float(response_headers.get("retry-after", 2 ** attempt * 5))
                self.sleep(min(wait, 120))
                continue
            data = _json(raw)
            if status >= 400:
                error = data.get("error") or {}
                raise CollectError(f"{method} {url.split('?')[0]} -> {status} {error.get('code')}: {error.get('message')}")
            return data
        raise CollectError(f"{method} {url.split('?')[0]} kept being throttled; try a smaller window.")

    def pages(self, url: str) -> Iterator[dict[str, Any]]:
        for _ in range(MAX_PAGES):
            data = self.call("GET", url)
            yield from data.get("value", [])
            url = data.get("@odata.nextLink")
            if not url:
                return
        raise CollectError(f"Stopped after {MAX_PAGES} pages; narrow the window or users.")


# ----------------------------------------------------------------- collectors


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _user_filter(field_name: str, users: list[str]) -> str:
    if not users:
        return ""
    clauses = " or ".join(f"{field_name} eq '{u.replace(chr(39), chr(39) * 2)}'" for u in users)
    return f" and ({clauses})"


SIGNIN_KINDS = {
    # Graph returns interactive sign-ins unless asked for another kind.
    "interactive": ("SignInLogs.json", ""),
    # Refresh and access token use: where a stolen token keeps working after the phish.
    "noninteractive": ("NonInteractiveSignInLogs.json", " and signInEventTypes/any(t: t eq 'nonInteractiveUser')"),
    # Applications signing in as themselves: where an app credential added by an attacker is used.
    "serviceprincipal": ("ServicePrincipalSignInLogs.json", " and signInEventTypes/any(t: t eq 'servicePrincipal')"),
}


def collect_signins(graph: Graph, start: datetime, end: datetime, users: list[str],
                    kind: str = "interactive") -> list[dict[str, Any]]:
    # beta carries userAgent, autonomousSystemNumber and the non-interactive and service principal kinds.
    who = "" if kind == "serviceprincipal" else _user_filter("userPrincipalName", users)
    query = f"createdDateTime ge {_iso(start)} and createdDateTime le {_iso(end)}" + SIGNIN_KINDS[kind][1] + who
    url = f"{GRAPH}/beta/auditLogs/signIns?" + urllib.parse.urlencode({"$filter": query, "$top": "999"})
    return list(graph.pages(url))


def collect_directory_audits(graph: Graph, start: datetime, end: datetime, users: list[str]) -> list[dict[str, Any]]:
    query = f"activityDateTime ge {_iso(start)} and activityDateTime le {_iso(end)}"
    if users:
        query += _user_filter("initiatedBy/user/userPrincipalName", users)
    url = f"{GRAPH}/v1.0/auditLogs/directoryAudits?" + urllib.parse.urlencode({"$filter": query, "$top": "999"})
    return list(graph.pages(url))


def collect_unified_audit_log(
    graph: Graph, start: datetime, end: datetime, users: list[str], poll_seconds: float = 15, max_wait: float = 3600,
    progress: Callable[[str], None] = print,
) -> tuple[list[dict[str, Any]], str]:
    body: dict[str, Any] = {
        "@odata.type": "#microsoft.graph.security.auditLogQuery",
        "displayName": f"case-zero {_iso(start)} to {_iso(end)}",
        "filterStartDateTime": _iso(start),
        "filterEndDateTime": _iso(end),
    }
    if users:
        body["userPrincipalNameFilters"] = users

    last_error: CollectError | None = None
    for version in ("beta", "v1.0"):
        base = f"{GRAPH}/{version}/security/auditLog/queries"
        try:
            query = graph.call("POST", base, body)
        except CollectError as error:
            last_error = error
            continue
        query_id = query["id"]
        waited = 0.0
        status = query.get("status")
        while status not in ("succeeded", "failed", "cancelled"):
            if waited >= max_wait:
                raise CollectError(f"Audit log query {query_id} still {status} after {int(max_wait)}s.")
            graph.sleep(poll_seconds)
            waited += poll_seconds
            status = graph.call("GET", f"{base}/{query_id}").get("status")
            progress(f"  Unified Audit Log search: {status} ({int(waited)}s)")
        if status != "succeeded":
            raise CollectError(f"Audit log query {query_id} ended as {status}.")
        records = []
        for record in graph.pages(f"{base}/{query_id}/records?$top=1000"):
            audit = record.get("auditData")
            if isinstance(audit, dict) and audit:
                records.append(audit)
            else:  # keep the record's own fields when auditData is missing
                records.append(
                    {
                        "Id": record.get("id"), "CreationTime": record.get("createdDateTime"),
                        "Operation": record.get("operation"), "RecordType": record.get("auditLogRecordType"),
                        "UserId": record.get("userPrincipalName") or record.get("userId"),
                        "ClientIP": record.get("clientIp"), "Workload": record.get("service"),
                    }
                )
        return records, version
    raise CollectError(f"Could not start a Unified Audit Log search: {last_error}")


# ----------------------------------------------------------------------- run


@dataclass
class CollectPlan:
    out: Path
    days: int = 30
    users: list[str] = field(default_factory=list)
    end: datetime | None = None
    sources: tuple[str, ...] = ("signins", "audit", "ual", "rules", "config")


# The tenant settings ``case-zero posture`` checks: file name and Graph v1.0 endpoint.
CONFIG_ENDPOINTS = {
    "ConditionalAccessPolicies.json": "identity/conditionalAccess/policies",
    "AuthorizationPolicy.json": "policies/authorizationPolicy",
    "AuthenticationMethodsPolicy.json": "policies/authenticationMethodsPolicy",
    "SecurityDefaults.json": "policies/identitySecurityDefaultsEnforcementPolicy",
}


def collect_configuration(graph: Graph) -> tuple[dict[str, Any], dict[str, str]]:
    """The tenant's current security settings, read-only. A setting the account can't read is reported, not fatal."""
    saved: dict[str, Any] = {}
    refused: dict[str, str] = {}
    for name, path in CONFIG_ENDPOINTS.items():
        url = f"{GRAPH}/v1.0/{path}"
        try:
            if name == "ConditionalAccessPolicies.json":
                saved[name] = {"value": list(graph.pages(url))}
            else:
                saved[name] = graph.call("GET", url)
        except CollectError as exc:
            refused[name] = str(exc)
    return saved, refused


def collect_inbox_rules(graph: Graph, users: list[str]) -> tuple[list[dict[str, Any]], int]:
    """Every inbox rule as it stands now, with its owner and the target folder's name.

    Mailboxes Graph can't open (unlicensed users, shared mailboxes without
    rights) are skipped and counted rather than stopping the collection.
    """
    if not users:
        url = f"{GRAPH}/v1.0/users?" + urllib.parse.urlencode({"$select": "userPrincipalName,mail", "$top": "999"})
        users = [u["userPrincipalName"].lower() for u in graph.pages(url) if u.get("mail") and u.get("userPrincipalName")]
    rules: list[dict[str, Any]] = []
    skipped = 0
    for upn in users[:MAX_MAILBOXES]:
        owner = urllib.parse.quote(upn)
        try:
            found = list(graph.pages(f"{GRAPH}/v1.0/users/{owner}/mailFolders/inbox/messageRules"))
        except CollectError:
            skipped += 1
            continue
        folders: dict[str, str | None] = {}
        for rule in found:
            folder = (rule.get("actions") or {}).get("moveToFolder")
            if folder and folder not in folders:
                try:
                    data = graph.call("GET", f"{GRAPH}/v1.0/users/{owner}/mailFolders/{urllib.parse.quote(folder)}?$select=displayName")
                    folders[folder] = data.get("displayName")
                except CollectError:
                    folders[folder] = None
            rules.append({**rule, "userPrincipalName": upn,
                          **({"moveToFolderName": folders[folder]} if folder and folders.get(folder) else {})})
    return rules, skipped + max(0, len(users) - MAX_MAILBOXES)


def collect(plan: CollectPlan, graph: Graph, progress: Callable[[str], None] = print) -> dict[str, Any]:
    if not 1 <= plan.days <= 180:
        raise CollectError("--days must be between 1 and 180 (Audit Standard retention).")
    end = plan.end or datetime.now(timezone.utc)
    start = end - timedelta(days=plan.days)
    users = [u.strip().lower() for u in plan.users if u.strip()]
    evidence = plan.out / "evidence"
    manifest: dict[str, Any] = {
        "tool": f"case-zero {__version__}",
        "window": {"start": _iso(start), "end": _iso(end)},
        "users": users or "all",
        "collected_at": _iso(datetime.now(timezone.utc)),
        "sources": {},
    }

    def save(folder: str, name: str, records: list[dict[str, Any]], **meta: Any) -> None:
        (evidence / folder).mkdir(parents=True, exist_ok=True)
        path = evidence / folder / name
        path.write_text(json.dumps(records, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        manifest["sources"][folder] = {"file": f"evidence/{folder}/{name}", "records": len(records), **meta}
        progress(f"  {folder}: {len(records):,} records")

    def save_more(folder: str, name: str, records: list[dict[str, Any]], kind: str) -> None:
        path = evidence / folder / name
        path.write_text(json.dumps(records, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        manifest["sources"][folder].setdefault("more", {})[kind] = {"file": f"evidence/{folder}/{name}", "records": len(records)}
        manifest["sources"][folder]["records"] += len(records)
        progress(f"  {folder} ({kind}): {len(records):,} records")

    if "signins" in plan.sources:
        for kind, (name, _) in SIGNIN_KINDS.items():
            progress(f"Collecting Entra sign-in logs ({kind})...")
            records = collect_signins(graph, start, end, users, kind)
            if kind == "interactive":
                save("SignInLogs", name, records, endpoint="beta/auditLogs/signIns")
            else:
                save_more("SignInLogs", name, records, kind)
    if "audit" in plan.sources:
        progress("Collecting Entra audit logs...")
        save("AuditLogs", "AuditLogs.json", collect_directory_audits(graph, start, end, users), endpoint="v1.0/auditLogs/directoryAudits")
    if "ual" in plan.sources:
        progress("Searching the Unified Audit Log (this runs server-side and can take several minutes)...")
        records, version = collect_unified_audit_log(graph, start, end, users, progress=progress)
        save("UnifiedAuditLog", "UAL.json", records, endpoint=f"{version}/security/auditLog/queries")

    if "rules" in plan.sources:
        progress("Reading every mailbox's inbox rules (current configuration, read-only)...")
        rules, skipped = collect_inbox_rules(graph, users)
        save("MailboxConfiguration", "InboxRules.json", rules, endpoint="v1.0/users/{id}/mailFolders/inbox/messageRules",
             mailboxes_skipped=skipped)

    if "config" in plan.sources:
        progress("Reading the tenant's Conditional Access, consent and authentication settings (read-only)...")
        settings, refused = collect_configuration(graph)
        folder = evidence / CONFIG_FOLDER
        folder.mkdir(parents=True, exist_ok=True)
        for name, data in settings.items():
            (folder / name).write_text(json.dumps(data, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        manifest["configuration"] = {"folder": f"evidence/{CONFIG_FOLDER}", "files": sorted(settings), "refused": refused}
        progress(f"  {CONFIG_FOLDER}: {len(settings)} of {len(CONFIG_ENDPOINTS)} settings"
                 + (f" ({len(refused)} refused; Policy.Read.All is needed)" if refused else ""))

    manifest["graph_requests"] = graph.requests
    plan.out.mkdir(parents=True, exist_ok=True)
    (plan.out / "collection.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest
