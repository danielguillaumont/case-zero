"""Watch mode: triage every tenant on a schedule and speak up only when something changes for the worse.

``case-zero watch watch.json`` makes one pass. Run it from Task Scheduler or
cron. For each tenant it

1. gets fresh evidence: the newest export in a drop folder (a folder or ZIP
   your own export job writes), or a read-only collection from Google
   Workspace or Okta with a token from the environment;
2. skips the tenant when the evidence hasn't changed since the last pass;
3. triages it with the attacker infrastructure confirmed at the other
   tenants (and any feeds you list under ``intel``), keeps the case under ``<state>/<tenant>/cases/<time>/`` and
   compares it with the last one;
4. raises an alert only for change that matters: an account newly confirmed or
   likely compromised (or one that got worse), a new rule or forwarding in
   place, a new lookalike domain in the mail flow, a new phishing click.

Alerts go to ``<state>/alerts.jsonl`` with full detail and, optionally, to a
webhook as a short message. By default the webhook gets counts and the case
folder, not account names or mail content; set ``include_accounts`` to name the
accounts. Nothing is ever changed in a tenant.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from casezero import __version__

AT_RISK = ("confirmed", "likely")
MAX_TENANTS = 500
FORMATS = ("json", "slack", "teams")
_SAFE = re.compile(r"[^A-Za-z0-9._-]+")

Post = Callable[[str, bytes, dict[str, str]], int]


class WatchError(ValueError):
    pass


@dataclass
class Tenant:
    name: str
    evidence: Path | None = None
    collect: dict[str, Any] | None = None
    domains: list[str] = field(default_factory=list)
    allowlist: Path | None = None


@dataclass
class Config:
    state: Path
    tenants: list[Tenant]
    webhook: dict[str, Any] | None = None
    ip_db: Path | None = None
    share_intel: bool = True
    intel: list[Path] = field(default_factory=list)


def safe(name: str) -> str:
    return _SAFE.sub("_", name).strip("._") or "tenant"


def load(path: Path) -> Config:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise WatchError(f"Can't read {path}: {exc}") from None
    base = path.parent

    def resolve(value: str | None) -> Path | None:
        if not value:
            return None
        p = Path(value).expanduser()
        return p if p.is_absolute() else base / p

    tenants = []
    names = set()
    for item in raw.get("tenants") or []:
        name = str(item.get("name") or "").strip()
        if not name:
            raise WatchError("Every tenant needs a name.")
        if safe(name) in names:
            raise WatchError(f"Two tenants share the name {name!r}.")
        names.add(safe(name))
        if bool(item.get("evidence")) == bool(item.get("collect")):
            raise WatchError(f"Tenant {name!r}: give either 'evidence' (a drop folder) or 'collect', not both.")
        collect = item.get("collect")
        if collect and collect.get("platform") not in ("google", "okta"):
            raise WatchError(f"Tenant {name!r}: unattended collection works for google and okta. For Microsoft 365, "
                             "point 'evidence' at the folder your export job writes.")
        tenants.append(Tenant(name, resolve(item.get("evidence")), collect, list(item.get("domains") or []),
                              resolve(item.get("allowlist"))))
    if not tenants:
        raise WatchError("No tenants in the watch file.")
    if len(tenants) > MAX_TENANTS:
        raise WatchError(f"{len(tenants)} tenants; the limit is {MAX_TENANTS}.")
    webhook = raw.get("webhook")
    if webhook:
        if webhook.get("format", "json") not in FORMATS:
            raise WatchError(f"webhook format must be one of {', '.join(FORMATS)}.")
        url = webhook.get("url") or os.environ.get(str(webhook.get("url_env") or ""), "")
        if webhook.get("url_env") and not url:
            raise WatchError(f"Set {webhook['url_env']} to the webhook URL.")
        if not url.startswith("https://"):
            raise WatchError("The webhook URL must start with https://.")
        webhook = {**webhook, "url": url}
    return Config(resolve(raw.get("state") or "case-zero-watch"), tenants, webhook, resolve(raw.get("ip_db")),
                  bool(raw.get("share_intel", True)), [p for p in (resolve(x) for x in raw.get("intel") or []) if p])


# Folders inside one export, by log type. Dated folders ("acme-2026-12-01") are separate exports.
_PART = re.compile(r"audit|sign.?in|log|trace|graph|mailbox|rule|config|google|okta|endpoint|web|proxy|browser|teams|entra|purview", re.I)


def newest(drop: Path) -> Path:
    """The evidence to triage in a drop folder: itself if it holds logs, else its newest child folder or ZIP.

    An export often keeps each kind of log in its own folder (AuditLogs, SignInLogs...). Picking the newest of those
    would read a quarter of the evidence and call it quiet.
    """
    if not drop.exists():
        raise WatchError(f"{drop} doesn't exist.")
    if drop.is_file():
        return drop
    children = [c for c in drop.iterdir() if not c.is_symlink() and not c.name.startswith(".")
                and (c.is_dir() or c.suffix.lower() == ".zip")]
    direct = [c for c in drop.iterdir() if c.is_file() and c.suffix.lower() in (".json", ".csv", ".jsonl", ".ndjson")]
    parts = [c for c in children if c.is_dir() and _PART.search(c.name) and not re.search(r"\d{4}", c.name)]
    if direct or not children or len(parts) > 1 or len(parts) == len(children) == 1:
        return drop
    return max(children, key=lambda c: (c.stat().st_mtime_ns, c.name))


def fingerprint(evidence: Path) -> str:
    """Cheap change check: names, sizes and modification times of every file."""
    digest = hashlib.sha256()
    files = [evidence] if evidence.is_file() else sorted(p for p in evidence.rglob("*") if p.is_file() and not p.is_symlink())
    for path in files:
        stat = path.stat()
        digest.update(f"{path.relative_to(evidence) if path != evidence else path.name}\0{stat.st_size}\0"
                      f"{stat.st_mtime_ns}\n".encode())
    return digest.hexdigest()


def _lookalikes(case: dict[str, Any] | None) -> set[str]:
    return {entry["domain"] for entry in ((case or {}).get("money") or {}).get("lookalikes", [])}


def _clicks(case: dict[str, Any] | None) -> set[tuple[str, str]]:
    return {(c["user"], c["host"]) for c in (case or {}).get("clicks") or []}


def alerts(old: dict[str, Any] | None, new: dict[str, Any]) -> list[dict[str, Any]]:
    """What changed for the worse. On the first pass, everything serious counts as new."""
    from casezero.diff import _footholds, _rank

    found: list[dict[str, Any]] = []
    before = {a["user"]: a["verdict"] for a in (old or {"accounts": []})["accounts"] if a["user"]}
    for account in new["accounts"]:
        user, verdict = account["user"], account["verdict"]
        if not user or verdict not in AT_RISK:
            continue
        was = before.get(user, "no_evidence")
        if was == verdict or _rank(verdict) <= _rank(was):
            continue
        found.append({"kind": "account", "user": user, "verdict": verdict, "was": was,
                      "text": f"{user}: {account['verdict_text'].lower()}"
                              + (f" (was {was.replace('_', ' ')})" if was != "no_evidence" else "")})
    old_holds = _footholds(old) if old else {}
    for key, item in _footholds(new).items():
        if key in old_holds:
            continue
        user, detection, what = key
        if next((a["verdict"] for a in new["accounts"] if a["user"] == user), None) not in AT_RISK + ("possible",):
            continue
        found.append({"kind": "foothold", "user": user, "detection": detection, "what": what,
                      "text": f"{user}: {_kind(detection)} '{what}'"})
    for domain in sorted(_lookalikes(new) - _lookalikes(old)):
        found.append({"kind": "lookalike", "domain": domain, "text": f"Lookalike domain in the mail flow: {domain}"})
    for user, host in sorted(_clicks(new) - _clicks(old)):
        found.append({"kind": "click", "user": user, "host": host, "text": f"{user} visited a phishing page on {host}"})
    return found


def _kind(detection: str) -> str:
    if "rule" in detection:
        return "inbox rule"
    if "forward" in detection:
        return "forwarding to"
    if "oauth" in detection or "consent" in detection or "grant" in detection:
        return "app access for"
    if "mfa" in detection or "factor" in detection:
        return "new MFA method"
    return detection


SUMMARY = {"account": "account(s) newly compromised or worse", "foothold": "new rule(s) or forwarding in place",
           "lookalike": "new lookalike domain(s)", "click": "new phishing click(s)"}


def message(tenant: str, case: dict[str, Any], found: list[dict[str, Any]], folder: Path,
            include_accounts: bool) -> str:
    if include_accounts:
        lines = [a["text"] for a in found]
    else:
        counts: dict[str, int] = {}
        for a in found:
            counts[a["kind"]] = counts.get(a["kind"], 0) + 1
        lines = [f"{n} {SUMMARY[kind]}" for kind, n in counts.items()]
    return (f"Case Zero: {tenant} needs attention. Overall verdict: {case['verdict_text']}.\n- "
            + "\n- ".join(lines) + f"\nCase: {folder}")


def payload(fmt: str, tenant: str, case: dict[str, Any], found: list[dict[str, Any]], folder: Path,
            include_accounts: bool) -> dict[str, Any]:
    text = message(tenant, case, found, folder, include_accounts)
    if fmt == "slack":
        return {"text": text}
    if fmt == "teams":
        return {"type": "message", "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
                        "version": "1.4", "body": [{"type": "TextBlock", "text": line, "wrap": True,
                                                    "weight": "Bolder" if n == 0 else "Default"}
                                                   for n, line in enumerate(text.split("\n"))]}}]}
    body: dict[str, Any] = {"tool": "case-zero", "version": __version__, "tenant": tenant, "verdict": case["verdict"],
                            "case_sha256": case["case_sha256"], "case_folder": str(folder),
                            "counts": {kind: sum(1 for a in found if a["kind"] == kind) for kind in SUMMARY}}
    if include_accounts:
        body["alerts"] = [a["text"] for a in found]
    return body


def urllib_post(url: str, body: bytes, headers: dict[str, str]) -> int:
    import urllib.request

    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(request, timeout=15) as response:  # noqa: S310 - https enforced in load()
        return response.status


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _evidence_for(tenant: Tenant, home: Path, stamp: str, transport) -> Path:
    if tenant.evidence:
        return newest(tenant.evidence)
    from casezero.collect import CollectError

    spec = tenant.collect or {}
    out = home / "collections" / stamp
    days = int(spec.get("days") or 7)
    try:
        if spec["platform"] == "google":
            from casezero.collect_google import TOKEN_ENV, collect_google

            collect_google(out, days, os.environ.get(TOKEN_ENV, ""), transport)
        else:
            from casezero.collect_okta import TOKEN_ENV, collect_okta

            collect_okta(out, days, str(spec.get("org") or ""), os.environ.get(TOKEN_ENV, ""), transport)
    except CollectError as exc:
        raise WatchError(str(exc)) from None
    return out / "evidence"


def run_once(config: Config, post: Post | None = None, transport=None, stamp: str | None = None) -> dict[str, Any]:
    from casezero import exports
    from casezero.report import render
    from casezero.triage import TriageInput, run

    from casezero.collect import urllib_transport

    transport = transport or urllib_transport
    from casezero.intel import Feed, export_rows, load as load_intel

    stamp = stamp or _now()
    config.state.mkdir(parents=True, exist_ok=True)
    results = []
    # The portfolio feed: attacker infrastructure from every tenant's latest case, plus any feeds you supply.
    portfolio = load_intel(config.intel) if config.intel else Feed()

    def share(label: str, case: dict[str, Any]) -> None:
        if config.share_intel:
            for row in export_rows(case, label):
                portfolio.add(row["type"], row["value"], row["context"], row["first_seen"], label, "portfolio")

    for tenant in config.tenants:
        status_file = config.state / safe(tenant.name) / "status.json"
        if status_file.is_file():
            last = json.loads(status_file.read_text(encoding="utf-8"))
            last_case = config.state / safe(tenant.name) / "cases" / str(last.get("case")) / "case.json"
            if last_case.is_file():
                share(tenant.name, json.loads(last_case.read_text(encoding="utf-8")))
    for tenant in config.tenants:
        home = config.state / safe(tenant.name)
        home.mkdir(parents=True, exist_ok=True)
        status_path = home / "status.json"
        status = json.loads(status_path.read_text(encoding="utf-8")) if status_path.is_file() else {}
        row: dict[str, Any] = {"tenant": tenant.name, "time": stamp}
        try:
            evidence = _evidence_for(tenant, home, stamp, transport)
            mark = fingerprint(evidence)
            feed = portfolio.without_case(tenant.name)
            known = sorted(f"{k}:{v}" for k, values in feed.entries.items() for v in values)
            intel_mark = hashlib.sha256("\n".join(known).encode()).hexdigest()
            if tenant.evidence and mark == status.get("fingerprint") and intel_mark == status.get("intel"):
                results.append({**row, "result": "unchanged", "verdict": status.get("verdict")})
                continue
            case = run(TriageInput(evidence=evidence, ip_db=config.ip_db, tenant_domains=tuple(tenant.domains),
                                   allowlist=tenant.allowlist, feed=feed if len(feed) else None))
        except Exception as exc:  # noqa: BLE001 - one tenant's failure must not stop the others
            results.append({**row, "result": "failed", "error": f"{type(exc).__name__}: {exc}"[:500]})
            continue
        previous_path = home / "cases" / status["case"] / "case.json" if status.get("case") else None
        previous = (json.loads(previous_path.read_text(encoding="utf-8"))
                    if previous_path and previous_path.is_file() else None)
        folder = home / "cases" / stamp
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "case.json").write_text(json.dumps(case, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        (folder / "report.html").write_text(render(case), encoding="utf-8")
        exports.write_all(case, folder)
        found = alerts(previous, case)
        share(tenant.name, case)
        status = {"fingerprint": mark, "intel": intel_mark, "case": stamp, "verdict": case["verdict"], "case_sha256": case["case_sha256"],
                  "evidence": str(evidence)}
        status_path.write_text(json.dumps(status, indent=2) + "\n", encoding="utf-8")
        row.update(result="alert" if found else "quiet", verdict=case["verdict"], case=str(folder), alerts=found)
        if found:
            with (config.state / "alerts.jsonl").open("a", encoding="utf-8") as log:
                log.write(json.dumps({"time": stamp, "tenant": tenant.name, "verdict": case["verdict"],
                                      "case": str(folder), "alerts": found}, ensure_ascii=False) + "\n")
            if config.webhook:
                hook = config.webhook
                body = payload(hook.get("format", "json"), tenant.name, case, found, folder,
                               bool(hook.get("include_accounts")))
                try:
                    code = (post or urllib_post)(hook["url"], json.dumps(body).encode("utf-8"),
                                                 {"Content-Type": "application/json"})
                    row["webhook"] = code
                except Exception as exc:  # noqa: BLE001 - a dead webhook mustn't lose the local alert
                    row["webhook"] = f"failed: {type(exc).__name__}"
        results.append(row)
    summary = {"time": stamp, "tenants": results,
               "alerts": sum(len(r.get("alerts", [])) for r in results),
               "failed": sum(1 for r in results if r["result"] == "failed")}
    (config.state / "last-run.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return summary


def schedule_hint(watch_file: Path, minutes: int) -> str:
    path = watch_file.resolve()
    cron = f"*/{minutes} * * * *" if minutes < 60 else f"0 */{max(1, minutes // 60)} * * *"
    return (f"Windows (Task Scheduler):\n  schtasks /Create /SC MINUTE /MO {minutes} /TN \"Case Zero watch\" "
            f"/TR \"case-zero watch \\\"{path}\\\"\"\n"
            f"Linux or macOS (crontab -e):\n  {cron} case-zero watch '{path}' >> '{path.parent}/watch.log' 2>&1")
