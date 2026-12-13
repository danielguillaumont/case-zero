"""The click: the phishing page a user visited before the attacker signed in as them.

Adversary-in-the-middle kits proxy the real sign-in page from a host the
attacker controls, so the visit leaves a trace in the user's browser history,
the web proxy or DNS. Case Zero scores each visit on signs that hold up
offline, with no reputation feed:

* ``sign_in_page``: a sign-in path or a sign-in page title on a host that isn't
  an identity provider's or the tenant's own;
* ``free_hosting``: the page sits on a free or disposable hosting platform;
* ``lookalike``: the host imitates the tenant's domain or an identity provider;
* ``ip_address``: the host is a bare IP address;
* ``redirect``: the visit came through a link shortener or an open redirect;
* ``email_in_url``: the user's address, plain or base64, is in the URL, which
  is how kits pre-fill the victim's name.

A visit is the lure when it is a sign-in page with at least one other sign and
an unfamiliar sign-in to the same account follows within six hours.
"""

from __future__ import annotations

import base64
import ipaddress
import re
from datetime import timedelta
from typing import Any
from urllib.parse import unquote, urlsplit

from casezero.model import Event
from casezero.money import imitates

WINDOW = timedelta(hours=6)
REDIRECT_GAP = timedelta(minutes=2)

IDENTITY = ("microsoftonline.com", "microsoft.com", "microsoft365.com", "live.com", "office.com", "office365.com",
            "outlook.com", "sharepoint.com", "windows.net", "msauth.net", "msftauth.net", "okta.com", "oktapreview.com",
            "okta-emea.com", "oktacdn.com", "google.com", "gmail.com", "googleapis.com", "duosecurity.com", "apple.com")
IMITATED = ("microsoftonline.com", "microsoft.com", "office.com", "outlook.com", "sharepoint.com", "okta.com",
            "google.com", "docusign.net", "dropbox.com", "adobe.com")
HOSTING = ("pages.dev", "workers.dev", "r2.dev", "web.app", "firebaseapp.com", "netlify.app", "vercel.app",
           "glitch.me", "github.io", "gitlab.io", "azurewebsites.net", "web.core.windows.net", "blob.core.windows.net",
           "s3.amazonaws.com", "onrender.com", "replit.app", "repl.co", "ngrok-free.app", "ngrok.io", "ngrok.app",
           "trycloudflare.com", "ipfs.io", "dweb.link", "weebly.com", "wixsite.com", "square.site", "webflow.io",
           "framer.app", "carrd.co", "godaddysites.com", "herokuapp.com", "fly.dev", "surge.sh", "000webhostapp.com",
           "firebasestorage.googleapis.com", "translate.goog", "notion.site", "typedream.app", "wordpress.com",
           "blogspot.com", "sharepoint-online.app")
SHORTENERS = ("bit.ly", "t.co", "tinyurl.com", "ow.ly", "is.gd", "rb.gy", "cutt.ly", "rebrand.ly", "shorturl.at", "t.ly",
              "lnkd.in", "buff.ly", "qrco.de", "s.id", "tiny.cc", "shorturl.gg")
LOGIN_PATH = re.compile(r"/(?:common|organizations|consumers)/oauth2|/oauth2?/|/log-?in\b|/sign-?in\b|/logon\b|/owa\b"
                        r"|/adfs/|/sso\b|/authorize\b|/auth/", re.IGNORECASE)
LOGIN_TITLE = re.compile(r"sign in to your account|sign in|log in|microsoft 365|office 365|outlook|onedrive|okta|"
                         r"verify your identity|shared a (?:file|document)|docusign", re.IGNORECASE)
OPEN_REDIRECT = re.compile(r"[?&](?:url|u|redirect|redirect_uri|target|dest|next|r)=https?(?::|%3a)", re.IGNORECASE)


def _under(host: str, suffixes: tuple[str, ...]) -> str | None:
    return next((s for s in suffixes if host == s or host.endswith("." + s)), None)


def is_shortener(host: str) -> bool:
    return _under(host, SHORTENERS) is not None


def _registrable(host: str) -> str:
    parts = host.split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in ("co", "com", "org", "net", "ac", "gov"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def _email_forms(user: str) -> list[str]:
    raw = user.encode("utf-8")
    forms = [user]
    for encode in (base64.b64encode, base64.urlsafe_b64encode):
        text = encode(raw).decode("ascii")
        forms += [text, text.rstrip("=")]
    return [f.lower() for f in forms if len(f) >= 8]


def signals(event: Event, user: str | None, tenant_domains: set[str], earlier: list[Event]) -> dict[str, str]:
    """What makes this visit look like a phishing page, keyed by signal name, with a short reason each."""
    host = str(event.details.get("host") or "")
    if not host:
        return {}
    found: dict[str, str] = {}
    own = any(host == d or host.endswith("." + d) for d in tenant_domains)
    identity = _under(host, IDENTITY)
    url = str(event.details.get("url") or "")
    path = urlsplit(url).path if url else ""
    title = str(event.details.get("title") or "")
    if not own and not identity:
        if path and LOGIN_PATH.search(path):
            found["sign_in_page"] = f"sign-in path {path[:60]}"
        elif title and LOGIN_TITLE.search(title):
            found["sign_in_page"] = f"page titled '{title[:60]}'"
    hosting = _under(host, HOSTING)
    if hosting and not own:
        found["free_hosting"] = f"hosted on {hosting}"
    if not own and not identity:
        registrable = _registrable(host)
        for original in sorted(tenant_domains) + list(IMITATED):
            why = imitates(registrable, original)
            if why:
                found["lookalike"] = f"imitates {original}: {why}"
                if original in IMITATED and "sign_in_page" not in found:
                    found["sign_in_page"] = f"imitates the {original} sign-in"
                break
    if _ip(host):
        found["ip_address"] = "the address is a bare IP"
    via = str(event.details.get("from_host") or "")
    if via and _under(via, SHORTENERS):
        found["redirect"] = f"reached through {via}"
    elif url and OPEN_REDIRECT.search(url):
        found["redirect"] = "reached through an open redirect"
    else:
        for prior in reversed(earlier):
            if event.timestamp - prior.timestamp > REDIRECT_GAP:
                break
            prior_host = str(prior.details.get("host") or "")
            if _under(prior_host, SHORTENERS):
                found["redirect"] = f"reached through {prior_host}"
                break
    if user and url:
        text = unquote(url).lower()
        if any(form in text for form in _email_forms(user)):
            found["email_in_url"] = "the user's address is in the URL"
    return found


ORDER = ("sign_in_page", "lookalike", "free_hosting", "ip_address", "email_in_url", "redirect")


def is_candidate(found: dict[str, str]) -> bool:
    return "sign_in_page" in found and len(found) >= 2


def facts(event: Event, found: dict[str, str]) -> dict[str, Any]:
    return {"url": str(event.details.get("url") or event.details.get("host"))[:500],
            "host": event.details.get("host"), "signals": [k for k in ORDER if k in found], "reasons": [found[k] for k in ORDER if k in found],
            "kind": event.details.get("kind")}


EMAIL_LOOKBACK = timedelta(hours=24)


def lures(findings: list[Any], events: list[Event], tenant_domains: set[str]) -> list[dict[str, Any]]:
    """The clicks that led to an attacker sign-in, with the email that carried each one and who else got it."""
    from casezero.money import _messages, correspondents

    clicks = [f for f in findings if f.detection == "web.phishing_click" and f.severity == "high"]
    if not clicks:
        return []
    messages = _messages(events)
    partners = correspondents(messages, tenant_domains)
    out = []
    for finding in sorted(clicks, key=lambda f: f.timestamp):
        user = finding.user
        inbound = [m for m in messages if user in m["recipients"] and m["sender"]
                   and m["sender"].rsplit("@", 1)[-1] not in tenant_domains
                   and finding.timestamp - EMAIL_LOOKBACK <= m["time"] <= finding.timestamp]
        # A sender the tenant has never dealt with beats a regular partner; then the latest before the click.
        inbound.sort(key=lambda m: (m["sender"].rsplit("@", 1)[-1] not in partners, m["time"]))
        email = inbound[-1] if inbound else None
        also: list[str] = []
        evidence = list(finding.evidence[:5])
        if email:
            same = [m for m in messages if m["sender"] == email["sender"] and m["subject"] == email["subject"]]
            also = sorted({r for m in same for r in m["recipients"]} - {user})
            evidence += [e for m in same for e in m["events"]][:20]
        out.append({
            "user": user, "visited": finding.timestamp.isoformat().replace("+00:00", "Z"),
            "url": finding.facts.get("url"), "host": finding.facts.get("host"), "signals": finding.facts.get("signals"),
            "reasons": finding.facts.get("reasons"), "minutes_before_signin": finding.facts.get("minutes_before_signin"),
            "signin_ip": finding.facts.get("signin_ip"),
            "email": {"sender": email["sender"], "subject": email["subject"],
                      "received": email["time"].isoformat().replace("+00:00", "Z"),
                      "known_sender": email["sender"].rsplit("@", 1)[-1] in partners} if email else None,
            "also_received": also,
            "evidence": evidence,
        })
    return out
