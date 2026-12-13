"""Collect Google Workspace audit activity from the Admin SDK Reports API, read-only.

``case-zero collect --platform google`` reads the ``login``, ``user_accounts``,
``token`` and ``admin`` activity for a time window and writes one JSON array per
application under ``evidence/GoogleWorkspace/``, the layout triage reads.

Signing a service-account JWT needs RSA, which Python's standard library
doesn't have, so the collector takes an OAuth access token instead: from
``gcloud auth print-access-token`` for an admin account, or from a service
account with domain-wide delegation, with the scope
``https://www.googleapis.com/auth/admin.reports.audit.readonly``. The token
comes from an environment variable so it never lands in shell history or in
the collection manifest.
"""

from __future__ import annotations

import json
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from casezero import __version__
from casezero.collect import MAX_PAGES, CollectError, Transport, _json

REPORTS = "https://admin.googleapis.com/admin/reports/v1/activity/users/all/applications"
APPLICATIONS = ("login", "user_accounts", "token", "admin")
SCOPE = "https://www.googleapis.com/auth/admin.reports.audit.readonly"
TOKEN_ENV = "CASEZERO_GOOGLE_TOKEN"


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def activities(app: str, start: datetime, end: datetime, token: str, transport: Transport) -> list[dict[str, Any]]:
    """Every activity for one application in [start, end], following nextPageToken."""
    if app not in APPLICATIONS:
        raise CollectError(f"Unsupported Google application {app!r}.")
    items: list[dict[str, Any]] = []
    page_token = None
    for _ in range(MAX_PAGES):
        query = {"startTime": _iso(start), "endTime": _iso(end), "maxResults": "1000"}
        if page_token:
            query["pageToken"] = page_token
        url = f"{REPORTS}/{app}?{urllib.parse.urlencode(query)}"
        status, _, body = transport("GET", url, {"Authorization": f"Bearer {token}", "Accept": "application/json"}, None)
        if status in (401, 403):
            raise CollectError(f"Google refused the Reports API call ({status}). The token needs the {SCOPE} scope "
                               "and an admin with access to audit reports.")
        if status != 200:
            raise CollectError(f"Reports API returned {status} for {app}: {body[:200]!r}")
        data = _json(body)
        items.extend(item for item in data.get("items") or [] if isinstance(item, dict))
        page_token = data.get("nextPageToken")
        if not page_token:
            return items
    raise CollectError(f"Stopped after {MAX_PAGES} pages of {app} activity; narrow --days.")


def collect_google(out: Path, days: int, token: str, transport: Transport,
                   now: datetime | None = None) -> dict[str, Any]:
    if not 1 <= days <= 180:
        raise CollectError("--days must be between 1 and 180 (Google keeps about six months of activity).")
    if not token:
        raise CollectError(f"Set {TOKEN_ENV} to an access token with the {SCOPE} scope, for example from "
                           "`gcloud auth print-access-token`.")
    end = now or datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    folder = out / "evidence" / "GoogleWorkspace"
    folder.mkdir(parents=True, exist_ok=True)
    sources = {}
    for app in APPLICATIONS:
        items = activities(app, start, end, token, transport)
        path = folder / f"{app}.json"
        path.write_text(json.dumps(items, indent=1) + "\n", encoding="utf-8")
        sources[app] = {"records": len(items), "file": path.relative_to(out).as_posix()}
    manifest = {"tool": f"case-zero {__version__}", "platform": "google", "window": {"start": _iso(start), "end": _iso(end)},
                "sources": sources}
    (out / "collection-google.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest
