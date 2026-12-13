"""Collect the Okta System Log from ``/api/v1/logs``, read-only.

``case-zero collect --platform okta --org https://acme.okta.com`` reads the
System Log for a time window, following Okta's ``Link: rel="next"`` pages, and
writes ``evidence/Okta/SystemLog.json``. Collect it beside the Microsoft 365
logs (into the same ``--out`` folder) and triage reads both as one case.

The API token comes from ``CASEZERO_OKTA_TOKEN`` (a read-only admin's token)
so it never lands in shell history or the manifest. Okta keeps 90 days.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from casezero import __version__
from casezero.collect import MAX_PAGES, CollectError, Transport

TOKEN_ENV = "CASEZERO_OKTA_TOKEN"
_NEXT = re.compile(r'<([^>]+)>\s*;\s*rel="next"')


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _org(url: str) -> str:
    parsed = urllib.parse.urlparse(url.strip().rstrip("/"))
    if parsed.scheme != "https" or not parsed.hostname or parsed.path not in ("", "/") or parsed.query:
        raise CollectError("--org must be the Okta org URL, like https://acme.okta.com.")
    return f"https://{parsed.hostname}"


def system_log(org: str, start: datetime, end: datetime, token: str, transport: Transport) -> list[dict[str, Any]]:
    base = _org(org)
    url = f"{base}/api/v1/logs?" + urllib.parse.urlencode({"since": _iso(start), "until": _iso(end), "limit": "1000",
                                                          "sortOrder": "ASCENDING"})
    records: list[dict[str, Any]] = []
    for _ in range(MAX_PAGES):
        status, headers, body = transport("GET", url, {"Authorization": f"SSWS {token}", "Accept": "application/json"}, None)
        if status in (401, 403):
            raise CollectError(f"Okta refused the System Log call ({status}). Use a token from an admin who can read "
                               "the System Log (Read-only Administrator is enough).")
        if status != 200:
            raise CollectError(f"Okta returned {status}: {body[:200]!r}")
        try:
            page = json.loads(body.decode("utf-8") or "[]")
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CollectError("Okta returned something other than JSON.") from exc
        if not isinstance(page, list):
            raise CollectError("Okta returned an unexpected System Log page.")
        records.extend(item for item in page if isinstance(item, dict))
        match = _NEXT.search(headers.get("link", ""))
        if not page or not match:
            return records
        nxt = match.group(1)
        if not nxt.startswith(base + "/api/v1/logs"):
            raise CollectError("Okta's next-page link points somewhere else; stopping.")
        url = nxt
    raise CollectError(f"Stopped after {MAX_PAGES} pages of System Log; narrow --days.")


def collect_okta(out: Path, days: int, org: str, token: str, transport: Transport,
                 now: datetime | None = None) -> dict[str, Any]:
    if not 1 <= days <= 90:
        raise CollectError("--days must be between 1 and 90 (Okta keeps 90 days of System Log).")
    if not token:
        raise CollectError(f"Set {TOKEN_ENV} to an Okta API token from a read-only administrator.")
    if not org:
        raise CollectError("--org is required for Okta, like https://acme.okta.com.")
    end = now or datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    records = system_log(org, start, end, token, transport)
    folder = out / "evidence" / "Okta"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "SystemLog.json"
    path.write_text(json.dumps(records, indent=1) + "\n", encoding="utf-8")
    manifest = {"tool": f"case-zero {__version__}", "platform": "okta", "org": _org(org),
                "window": {"start": _iso(start), "end": _iso(end)},
                "sources": {"okta": {"records": len(records), "file": path.relative_to(out).as_posix()}}}
    (out / "collection-okta.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest
