"""The click: browser history and web logs, lure scoring, and the email that carried it."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from casezero import click
from casezero.cli import main
from casezero.ingest import ingest
from casezero.model import Event, Provenance, Source
from casezero.synth import generate
from casezero.synth.web import _chromium, _firefox

USER = "jo.doe@contoso.example"
DOMAINS = {"contoso.example"}


def _rows() -> list[dict]:
    when = datetime(2026, 11, 10, 14, 0, tzinfo=timezone.utc)
    return [
        {"when": when, "url": "https://bit.ly/abc", "title": "", "from": None, "label": None},
        {"when": when.replace(second=3), "url": "https://doc-review-123.pages.dev/common/oauth2/v2.0/authorize?x=1",
         "title": "Sign in to your account", "from": 0, "label": None},
    ]


def _event(url: str, title: str = "", user: str = USER, from_host: str | None = None, minute: int = 0) -> Event:
    from urllib.parse import urlsplit

    details = {"kind": "browser", "url": url, "host": urlsplit(url).hostname, "title": title}
    if from_host:
        details["from_host"] = from_host
    return Event(datetime(2026, 11, 10, 14, minute, tzinfo=timezone.utc), Source.WEB, "BrowserVisit", user, None, None,
                 "chromium", None, None, Provenance("f", "visit:1", "a" * 64), details)


def test_chromium_and_firefox_history_are_read_from_a_copy(tmp_path: Path) -> None:
    for name, writer in (("History", _chromium), ("places.sqlite", _firefox)):
        folder = tmp_path / name / "Browser" / USER
        folder.mkdir(parents=True)
        writer(folder / name, _rows(), 0)
        before = hashlib.sha256((folder / name).read_bytes()).hexdigest()
        result = ingest(tmp_path / name)
        events = [e for e in result.events if e.source is Source.WEB]
        assert [e.details["host"] for e in events] == ["bit.ly", "doc-review-123.pages.dev"]
        assert {e.user for e in events} == {USER}
        assert events[1].details["from_host"] == "bit.ly" and events[1].details.get("redirect") is True
        assert events[1].provenance.record_id == "2"
        assert hashlib.sha256((folder / name).read_bytes()).hexdigest() == before


def test_unrelated_sqlite_file_is_skipped_with_a_reason(tmp_path: Path) -> None:
    db = sqlite3.connect(tmp_path / "notes.db")
    db.execute("CREATE TABLE notes(id INTEGER, body TEXT)")
    db.commit()
    db.close()
    result = ingest(tmp_path)
    assert result.files[0].skipped_reason and "not a Chromium or Firefox history" in result.files[0].skipped_reason


def test_proxy_and_dns_logs(tmp_path: Path) -> None:
    (tmp_path / "proxy.csv").write_text(
        "time,cs-username,c-ip,url,action\n2026-11-10T14:00:00Z,CONTOSO\\jo.doe@contoso.example,10.0.0.5,"
        "https://evil.example/login,allowed\n", encoding="utf-8")
    (tmp_path / "dns.json").write_text(json.dumps([
        {"timestamp": "2026-11-10T14:00:01Z", "client_ip": "10.0.0.5", "query_name": "evil.example.", "query_type": "A"}]),
        encoding="utf-8")
    events = sorted((e for e in ingest(tmp_path).events), key=lambda e: e.operation)
    assert [e.operation for e in events] == ["DnsQuery", "WebRequest"]
    dns, proxy = events
    assert dns.details["host"] == "evil.example" and dns.user is None and dns.ip is None
    assert proxy.user == USER and proxy.details["client_ip"] == "10.0.0.5" and proxy.ip is None


def test_signals() -> None:
    assert click.signals(_event("https://login.microsoftonline.com/common/oauth2/authorize"), USER, DOMAINS, []) == {}
    partner = click.signals(_event("https://portal.partner.example/login"), USER, DOMAINS, [])
    assert set(partner) == {"sign_in_page"} and not click.is_candidate(partner)
    hosted = click.signals(_event("https://share-file-55.pages.dev/owa/auth/logon.aspx"), USER, DOMAINS, [])
    assert click.is_candidate(hosted) and "free_hosting" in hosted
    import base64

    hint = base64.urlsafe_b64encode(USER.encode()).decode().rstrip("=")
    lookalike = click.signals(_event(f"https://mail.c0ntoso.example/x#{hint}"), USER, DOMAINS, [])
    assert {"lookalike", "email_in_url"} <= set(lookalike)
    imitator = click.signals(_event("https://login.microsoftonline-secure.example/"), USER, DOMAINS, [])
    assert click.is_candidate(imitator)
    bare = click.signals(_event("http://203.0.113.9/login"), USER, DOMAINS, [])
    assert click.is_candidate(bare) and "ip_address" in bare
    via = click.signals(_event("https://x.example/signin", from_host="t.co"), USER, DOMAINS, [])
    assert via.get("redirect") == "reached through t.co"
    own = click.signals(_event("https://intranet.contoso.example/login"), USER, DOMAINS, [])
    assert own == {}


def _triage(tmp_path: Path, scenario: str, seed: int) -> tuple[dict, dict]:
    truth = generate(scenario, seed, tmp_path / "gen", randomize=True, message_trace=True, snapshot=True, web=True)
    assert main(["triage", str(tmp_path / "gen" / "evidence"), "--ip-context", str(tmp_path / "gen" / "ground_truth.json"),
                 "--out", str(tmp_path / "rep")]) in (0, 1)
    return truth, json.loads((tmp_path / "rep" / "case.json").read_text(encoding="utf-8"))


def test_aitm_click_is_traced_to_the_email_and_its_other_recipients(tmp_path: Path) -> None:
    truth, case = _triage(tmp_path, "aitm", 11)
    lure = truth["web"]["lure"]
    assert len(case["clicks"]) == 1
    found = case["clicks"][0]
    assert found["user"] == truth["victim"] and found["host"] == lure["host"]
    assert found["email"]["sender"] == lure["sender"] and found["email"]["known_sender"] is False
    assert set(found["also_received"]) == set(lure["recipients"]) - {truth["victim"]}
    victim = next(a for a in case["accounts"] if a["user"] == truth["victim"])
    assert victim["answers"]["first_access"]["answer"].startswith("It started with a visit to")
    # The user's own browsing never counts as attacker activity.
    assert victim["first_attacker_activity"] > found["visited"]
    report = (tmp_path / "rep" / "report.html").read_text(encoding="utf-8")
    assert 'id="click"' in report and "Also received the lure" in report
    indicators = (tmp_path / "rep" / "indicators.csv").read_text(encoding="utf-8")
    assert "domain-name," + lure["host"] in indicators


def test_clean_tenant_has_no_click(tmp_path: Path) -> None:
    _, case = _triage(tmp_path, "clean", 5)
    assert case["clicks"] == []
    assert all(f["severity"] == "low" for f in case["findings"] if f["detection"] == "web.phishing_click")


def test_hostile_url_is_escaped_in_the_report(tmp_path: Path) -> None:
    case = json.loads(json.dumps({"clicks": [{
        "user": USER, "visited": "2026-11-10T14:00:00Z", "url": "https://x.pages.dev/login?<script>alert(1)</script>",
        "host": "x.pages.dev", "signals": ["sign_in_page"], "reasons": ["<b>bold</b>"], "minutes_before_signin": 5,
        "signin_ip": "192.0.2.1", "email": None, "also_received": [], "evidence": []}]}))
    from casezero.report import _click

    html = _click(case)
    assert "<script>" not in html and "&lt;b&gt;" in html
