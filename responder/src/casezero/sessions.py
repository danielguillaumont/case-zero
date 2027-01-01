"""One stolen session, followed end to end.

Microsoft stamps the sign-in session and the access token on what each does in Exchange, SharePoint, Teams and
Graph. So an action can be tied to the exact sign-in that allowed it, even when the action's own record shows no
address, a Microsoft address, or a new proxy each time.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from casezero.baseline import Baseline
from casezero.model import SIGNIN_SOURCES, Event, Source

MAX_STEPS = 60


def _iso(event: Event) -> str:
    return event.timestamp.isoformat().replace("+00:00", "Z")


class Thread:
    """What the attacker held for one user: token IDs, and sessions that were theirs alone or shared with the user."""

    def __init__(self, user_events: list[Event], attacker_ips: list[str], baseline: Baseline):
        ips = set(attacker_ips)
        self.ips = ips
        self.tokens: set[str] = set()
        self.sessions: set[str] = set()
        home: set[str] = set()
        for event in user_events:
            if event.source not in SIGNIN_SOURCES or event.operation != "SignIn" or not event.success:
                continue
            session = event.details.get("session_id")
            if event.ip in ips:
                if event.details.get("token_id"):
                    self.tokens.add(str(event.details["token_id"]))
                if session:
                    self.sessions.add(str(session))
            elif session and baseline.familiar_source(event.user, event.ip):
                home.add(str(session))
        self.shared = self.sessions & home
        self.baseline = baseline

    def owns(self, event: Event) -> bool:
        """This event was made with something only the attacker held."""
        token, session = event.details.get("token_id"), event.details.get("session_id")
        if token and token in self.tokens:
            return True
        if not session or session not in self.sessions:
            return False
        if session not in self.shared:
            return True
        # The user's own session, stolen: only what came from elsewhere is the attacker's.
        return bool(event.ip) and not self.baseline.familiar_source(event.user, event.ip)


_WHAT = {
    "MailItemsAccessed": "Read mail", "Send": "Sent mail", "SendAs": "Sent mail", "SendOnBehalf": "Sent mail",
    "New-InboxRule": "Created an inbox rule", "Set-InboxRule": "Changed an inbox rule",
    "UpdateInboxRules": "Changed an inbox rule", "SignIn": "Signed in", "UserLoggedIn": "Signed in",
    "FileDownloaded": "Downloaded files", "FileAccessed": "Opened files", "FileSyncDownloadedFull": "Synced files",
    "HardDelete": "Deleted mail", "SoftDelete": "Deleted mail", "MoveToDeletedItems": "Deleted mail",
    "CopilotInteraction": "Asked Copilot", "AnonymousLinkCreated": "Created a public link",
    "MessageSent": "Sent a Teams message", "ChatCreated": "Opened a Teams chat",
}
_GRAPH = {"mail read": "Read mail through Graph", "mail sent": "Sent mail through Graph", "mail rules": "Changed inbox rules through Graph",
          "files": "Opened files through Graph", "directory": "Listed people and groups through Graph", "other": "Called Graph"}
_SERVICE = {Source.ENTRA_SIGNIN: "Sign-in", Source.GRAPH_ACTIVITY: "Graph", Source.OKTA: "Sign-in",
            Source.GOOGLE_LOGIN: "Sign-in"}


def _describe(event: Event) -> str:
    if event.source is Source.GRAPH_ACTIVITY:
        return _GRAPH.get(str(event.details.get("area")), "Called Graph")
    return _WHAT.get(event.operation, event.operation)


def trace(user: str, thread: Thread, activity: list[Event]) -> dict[str, Any] | None:
    """The attacker's activity that a session or token ties together, as steps. None when the logs carry no such IDs."""
    if not thread.sessions:
        return None
    held = [e for e in activity if thread.owns(e)]
    linked = [e for e in held if e.source not in SIGNIN_SOURCES]
    if not linked:
        return None
    steps: list[dict[str, Any]] = []
    for event in sorted(held, key=lambda e: e.timestamp):
        what, service = _describe(event), _SERVICE.get(event.source) or str(event.details.get("workload") or "Microsoft 365")
        last = steps[-1] if steps else None
        if last and last["what"] == what and last["service"] == service and last["ip"] == event.ip:
            last["count"] += 1
            last["until"] = _iso(event)
            if len(last["evidence"]) < 20:
                last["evidence"].append(event.event_id)
            continue
        steps.append({"at": _iso(event), "until": _iso(event), "service": service, "what": what, "count": 1,
                      "ip": event.ip, "evidence": [event.event_id]})
    services: dict[str, int] = defaultdict(int)
    for step in steps:
        services[step["service"]] += step["count"]
    by_link_only = [e for e in linked if e.ip not in thread.ips]
    return {
        "user": user,
        "sessions": sorted(thread.sessions),
        "shared_with_user": bool(thread.shared),
        "first": steps[0]["at"], "last": steps[-1]["until"],
        "actions": len(linked),
        "addresses": sorted({e.ip for e in held if e.ip}),
        "found_by_link_only": len(by_link_only),
        "services": dict(sorted(services.items())),
        "steps": steps[:MAX_STEPS], "steps_total": len(steps),
    }
