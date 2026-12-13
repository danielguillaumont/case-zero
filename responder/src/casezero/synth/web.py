"""Browser history and proxy logs to go with a synthetic tenant, with the phishing click.

Every user browses on weekdays: Microsoft 365, partner portals (some with a
sign-in page of their own), news, a hosted roster app, a status page on a free
host and the odd shortened link. One colleague signs in to a legitimate demo
app hosted on a free platform: a sign-in page on free hosting that nothing
follows, which must not be mistaken for the lure.

In the adversary-in-the-middle scenarios the victim gets a phishing email, then
visits the kit's sign-in page minutes to hours before the attacker's first
sign-in. The other recipients of the same email land in the message trace.

The evidence comes as a Chromium or Firefox history for the victim and two
colleagues, a proxy log for everyone, or both, drawn from the seed. It uses its
own random stream and is only written on request.
"""

from __future__ import annotations

import base64
import csv
import io
import random
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from casezero.synth.trace import _us

LURE_SCENARIOS = ("aitm", "aitm_spread")
CHROME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)

BENIGN = [
    ("https://www.office.com/", "Microsoft 365"),
    ("https://outlook.office.com/mail/", "Mail - Outlook"),
    ("https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=4765445b-32c6-49b0-83e6-1d93765276ca",
     "Sign in to your account"),
    ("https://teams.microsoft.com/v2/", "Microsoft Teams"),
    ("https://portal.practice-software.example/login", "Practice Portal - Sign in"),
    ("https://orders.dental-supply.example/account/signin", "Dental Supply - Sign in"),
    ("https://orders.dental-supply.example/catalog/impression-materials", "Impression materials"),
    ("https://www.dental-journal.example/news", "Dental Journal"),
    ("https://clinic-roster.vercel.app/week", "Clinic roster"),
    ("https://status-practice-software.pages.dev/", "Practice Software status"),
    ("https://www.google.com/search?q=composite+resin+shade+guide", "composite resin shade guide - Google Search"),
    ("https://weather.example/toronto", "Toronto weather"),
    ("https://www.lab-partners.example/cases", "Lab Partners - Cases"),
]
SHORT = ("https://bit.ly/3kQ9xLm", "https://www.dental-journal.example/ce-courses")
DEMO_LOGIN = ("https://scheduling-demo.vercel.app/login", "Scheduling demo - Log in")
LURE_SENDERS = ["no-reply@docshare-notify.example", "voicemail@unified-msg.example", "it-desk@mailbox-quota.example",
                "sign@e-sign-portal.example"]
LURE_SUBJECTS = ["You have a new shared document: Q4 statement", "Voicemail received (0:43)",
                 "Action required: mailbox storage full", "Please review and sign: payment authorization"]
LURE_WORDS = ["secure-docs", "share-file", "doc-review", "m365-portal", "auth-check"]


def _lure_url(rng: random.Random, victim: str, domain: str) -> tuple[str, str]:
    hint = base64.urlsafe_b64encode(victim.encode()).decode().rstrip("=")
    kind = rng.choice(["pages", "workers", "lookalike", "ip", "netlify"])
    path = rng.choice(["/common/oauth2/v2.0/authorize", "/owa/auth/logon.aspx", "/login"])
    if kind == "pages":
        host = f"{rng.choice(LURE_WORDS)}-{rng.randint(100, 999)}.pages.dev"
    elif kind == "workers":
        host = f"{rng.choice(LURE_WORDS)}.{rng.choice(['acct', 'edge', 'node'])}{rng.randint(10, 99)}.workers.dev"
    elif kind == "netlify":
        host = f"{rng.choice(LURE_WORDS)}{rng.randint(10, 99)}.netlify.app"
    elif kind == "lookalike":
        host = rng.choice(["login.microsoftonline-secure.example", f"mail.{domain.replace('dental', 'dentai')}",
                           "login.rnicrosoftonline.example"])
    else:
        host = f"203.0.113.{rng.randint(10, 90)}"
    query = rng.choice([f"?login_hint={hint}", f"#{hint}", f"?client=office&sso_reload=true&u={hint}", "?redirect=office"])
    return f"https://{host}{path}{query}", host


def _first_signin(signins: list[dict[str, Any]], malicious: set[str], user: str) -> datetime | None:
    times = [r["createdDateTime"] for r in signins if r["id"] in malicious and r["userPrincipalName"] == user]
    if not times:
        return None
    return datetime.strptime(min(times).rstrip("Z"), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)


def build(signins: list[dict[str, Any]], truth: dict[str, Any], users: list[str], traveller: str, domain: str,
          rng: random.Random) -> dict[str, Any]:
    """Visits per user, the lure (if any) and the trace rows for the phishing email."""
    start = datetime.strptime(truth["window"]["start"].rstrip("Z"), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    days = 14
    visits: dict[str, list[dict[str, Any]]] = {u: [] for u in users}
    controls: list[tuple[str, int]] = []

    def visit(user: str, when: datetime, url: str, title: str, from_index: int | None = None, label: str | None = None) -> int:
        visits[user].append({"when": when, "url": url, "title": title, "from": from_index, "label": label})
        return len(visits[user]) - 1

    for day in range(days):
        date = start + timedelta(days=day)
        if date.weekday() >= 5:
            continue
        for user in users:
            for _ in range(rng.randint(6, 14)):
                url, title = rng.choice(BENIGN)
                visit(user, date + timedelta(hours=13, minutes=rng.randint(0, 540), seconds=rng.randint(0, 59)), url, title)
            if rng.random() < 0.15:
                when = date + timedelta(hours=14, minutes=rng.randint(0, 400))
                first = visit(user, when, *SHORT[:1], "")
                visit(user, when + timedelta(seconds=2), SHORT[1], "Continuing education", from_index=first)
    demo_user = rng.choice([u for u in users if u != traveller])
    demo_day = start + timedelta(days=rng.choice([1, 2, 3, 8, 9]), hours=15, minutes=rng.randint(0, 120))
    controls.append((demo_user, visit(demo_user, demo_day, *DEMO_LOGIN, label="benign_control")))

    attack = truth.get("attack") or {}
    malicious_signins = set(truth["malicious_record_ids"].get("entra_signin", []))
    lure: dict[str, Any] | None = None
    trace_rows: list[dict[str, Any]] = []
    if truth["scenario"] in LURE_SCENARIOS and truth.get("victim"):
        victim = truth["victim"]
        url, host = _lure_url(rng, victim, domain)
        clicks = []
        targets = [victim] + [v["user"] for v in attack.get("additional_victims", [])]
        for n, user in enumerate(targets):
            first = _first_signin(signins, malicious_signins, user)
            if first is None:
                continue
            when = first - timedelta(minutes=rng.randint(4, 150))
            user_url = url.replace(base64.urlsafe_b64encode(victim.encode()).decode().rstrip("="),
                                   base64.urlsafe_b64encode(user.encode()).decode().rstrip("="))
            via = None
            if rng.random() < 0.4:
                via = visit(user, when - timedelta(seconds=3), f"https://bit.ly/{rng.randint(10**6, 10**7)}", "",
                            label="malicious")
            index = visit(user, when, user_url, rng.choice(["Sign in to your account", "Outlook", ""]), from_index=via,
                          label="malicious")
            visit(user, when + timedelta(seconds=rng.randint(20, 90)), user_url.split("?")[0].split("#")[0],
                  "Sign in to your account", label="malicious")
            clicks.append({"user": user, "time": when.isoformat().replace("+00:00", "Z"), "index": index})
        if clicks:
            sender, subject = rng.choice(LURE_SENDERS), rng.choice(LURE_SUBJECTS)
            sent = datetime.fromisoformat(clicks[0]["time"].replace("Z", "+00:00")) - timedelta(minutes=rng.randint(6, 180))
            others = rng.sample([u for u in users if u not in targets], rng.randint(2, 4))
            message_id = f"<{rng.getrandbits(64):016x}@{sender.rsplit('@', 1)[1]}>"
            trace_id = f"{rng.getrandbits(128):032x}"
            for recipient in sorted([victim] + others):
                trace_rows.append({"Received": _us(sent), "SenderAddress": sender, "RecipientAddress": recipient,
                                   "Subject": subject, "Status": "Delivered", "ToIP": "",
                                   "FromIP": f"192.0.2.{rng.randint(200, 230)}", "Size": rng.randint(9_000, 40_000),
                                   "MessageId": message_id, "MessageTraceId": trace_id})
            lure = {"url": url, "host": host, "sender": sender, "subject": subject, "sent": _us(sent),
                    "recipients": sorted([victim] + others), "clicks": clicks}
    for user in users:
        visits[user].sort(key=lambda v: v["when"])
    return {"visits": visits, "lure": lure, "trace_rows": trace_rows}


def _ids(user_index: int, n: int) -> int:
    return user_index * 100_000 + n + 1


def write(built: dict[str, Any], users: list[str], victim: str | None, evidence: Path, rng: random.Random) -> dict[str, Any]:
    """Write the evidence and return what was written and the record IDs of the lure and the controls."""
    form = rng.choice(["chromium", "firefox", "proxy", "chromium+proxy"])
    malicious: list[str] = []
    controls: list[str] = []
    collected = [u for u in users if u == victim]
    collected += rng.sample([u for u in users if u != victim], 2)
    lure = built["lure"]
    if lure:
        collected += [c["user"] for c in lure["clicks"] if c["user"] not in collected]
    demo = next(u for u in users if any(v["label"] == "benign_control" for v in built["visits"][u]))
    if demo not in collected:
        collected.append(demo)
    if form in ("chromium", "firefox", "chromium+proxy"):
        for user in collected:
            index = users.index(user)
            folder = evidence / "Browser" / user
            folder.mkdir(parents=True, exist_ok=True)
            rows = built["visits"][user]
            if form == "firefox":
                _firefox(folder / "places.sqlite", rows, index)
            else:
                _chromium(folder / "History", rows, index)
            for n, row in enumerate(rows):
                (malicious if row["label"] == "malicious" else controls if row["label"] == "benign_control" else []).append(
                    str(_ids(index, n)))
    if "proxy" in form:
        folder = evidence / "WebProxy"
        folder.mkdir(parents=True, exist_ok=True)
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=["time", "user", "client_ip", "url", "action", "request_id"],
                                lineterminator="\r\n")
        writer.writeheader()
        merged = sorted(((row["when"], user, n, row) for user in users for n, row in enumerate(built["visits"][user])),
                        key=lambda item: (item[0], item[1], item[2]))
        for when, user, n, row in merged:
            request = f"px-{_ids(users.index(user), n)}"
            writer.writerow({"time": when.isoformat().replace("+00:00", "Z"), "user": user,
                             "client_ip": f"10.0.0.{20 + users.index(user)}", "url": row["url"], "action": "allowed",
                             "request_id": request})
            if row["label"] == "malicious":
                malicious.append(request)
            elif row["label"] == "benign_control":
                controls.append(request)
        (folder / "proxy.csv").write_text(buffer.getvalue(), encoding="utf-8", newline="")
    return {"form": form, "collected": collected, "malicious": sorted(set(malicious)), "benign_controls": sorted(set(controls)),
            "lure": lure}


def _chromium(path: Path, rows: list[dict[str, Any]], index: int) -> None:
    db = sqlite3.connect(path)
    db.executescript(
        "CREATE TABLE urls(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER DEFAULT 0,"
        " typed_count INTEGER DEFAULT 0, last_visit_time INTEGER NOT NULL, hidden INTEGER DEFAULT 0);"
        "CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER NOT NULL, visit_time INTEGER NOT NULL,"
        " from_visit INTEGER, transition INTEGER DEFAULT 0 NOT NULL, segment_id INTEGER, visit_duration INTEGER DEFAULT 0);")
    url_ids: dict[str, int] = {}
    for n, row in enumerate(rows):
        stamp = int((row["when"] - CHROME_EPOCH).total_seconds() * 1_000_000)
        if row["url"] not in url_ids:
            url_ids[row["url"]] = len(url_ids) + 1
            db.execute("INSERT INTO urls(id, url, title, visit_count, last_visit_time) VALUES (?, ?, ?, 0, ?)",
                       (url_ids[row["url"]], row["url"], row["title"], stamp))
        db.execute("UPDATE urls SET visit_count = visit_count + 1, last_visit_time = ? WHERE id = ?", (stamp, url_ids[row["url"]]))
        from_visit = _ids(index, row["from"]) if row["from"] is not None else 0
        transition = 0x30000000 | (0x40000000 if row["from"] is not None else 0)
        db.execute("INSERT INTO visits(id, url, visit_time, from_visit, transition) VALUES (?, ?, ?, ?, ?)",
                   (_ids(index, n), url_ids[row["url"]], stamp, from_visit, transition))
    db.commit()
    db.close()


def _firefox(path: Path, rows: list[dict[str, Any]], index: int) -> None:
    db = sqlite3.connect(path)
    db.executescript(
        "CREATE TABLE moz_places(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, rev_host LONGVARCHAR,"
        " visit_count INTEGER DEFAULT 0, hidden INTEGER DEFAULT 0, typed INTEGER DEFAULT 0, last_visit_date INTEGER,"
        " guid TEXT);"
        "CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY, from_visit INTEGER, place_id INTEGER, visit_date INTEGER,"
        " visit_type INTEGER, session INTEGER);")
    place_ids: dict[str, int] = {}
    for n, row in enumerate(rows):
        stamp = int((row["when"] - UNIX_EPOCH).total_seconds() * 1_000_000)
        if row["url"] not in place_ids:
            place_ids[row["url"]] = len(place_ids) + 1
            db.execute("INSERT INTO moz_places(id, url, title, visit_count, last_visit_date) VALUES (?, ?, ?, 0, ?)",
                       (place_ids[row["url"]], row["url"], row["title"], stamp))
        from_visit = _ids(index, row["from"]) if row["from"] is not None else 0
        db.execute("INSERT INTO moz_historyvisits(id, from_visit, place_id, visit_date, visit_type) VALUES (?, ?, ?, ?, ?)",
                   (_ids(index, n), from_visit, place_ids[row["url"]], stamp, 5 if row["from"] is not None else 1))
    db.commit()
    db.close()
