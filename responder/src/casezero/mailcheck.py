"""Is this email real? One suspicious message in, a plain answer out.

Most people who suspect fraud don't have a log export. They have one strange email. This module reads it the way an
investigator would: who really sent it, what it wants, where its links go and what is attached. Nothing in the
message is opened, run or fetched, and no address in it is contacted.

It never says an email is safe. Mail from a real, taken-over mailbox passes every technical check, so any request to
change where money goes gets the same advice: call a number you already have.
"""

from __future__ import annotations

import hashlib
import html
import json
import re
from dataclasses import dataclass, field
from email import message_from_bytes, policy
from email.errors import MessageError
from email.message import EmailMessage
from email.utils import getaddresses
from html.parser import HTMLParser
from typing import Any
from urllib.parse import unquote, urlsplit

from casezero.money import imitates
from casezero.safe_text import ai_directed, hidden_characters, mixed_script, one_line

MAX_BYTES = 25 * 1024 * 1024
MAX_TEXT = 200_000
DANGER, CAUTION, CLEAR = "danger", "caution", "no_red_flags"
HEADLINE = {
    DANGER: "Do not act on this email",
    CAUTION: "Check before you act",
    CLEAR: "No red flags found",
}
FREEMAIL = frozenset("gmail.com googlemail.com outlook.com hotmail.com live.com msn.com yahoo.com ymail.com aol.com icloud.com "
                     "me.com proton.me protonmail.com gmx.com gmx.de gmx.net mail.com zoho.com yandex.com tutanota.com "
                     "web.de orange.fr free.fr laposte.net".split())
BRANDS = ("microsoft.com", "office.com", "microsoftonline.com", "sharepoint.com", "docusign.com", "docusign.net", "adobe.com",
          "google.com", "paypal.com", "dropbox.com", "intuit.com", "quickbooks.com", "amazon.com", "apple.com", "workday.com",
          "myworkday.com", "netflix.com", "fedex.com", "linkedin.com", "stripe.com", "xero.com", "sage.com")
SHORTENERS = frozenset("bit.ly tinyurl.com t.co goo.gl ow.ly is.gd buff.ly rebrand.ly cutt.ly shorturl.at t.ly rb.gy tiny.cc "
                       "lnkd.in s.id qr.ae".split())
RISKY_FILES = {
    "program": ("exe", "scr", "com", "bat", "cmd", "ps1", "vbs", "js", "jse", "wsf", "hta", "msi", "lnk", "jar", "reg", "pif", "scf", "url"),
    "disk image": ("iso", "img", "vhd", "vhdx"),
    "web page": ("html", "htm", "shtml", "xhtml", "mht", "svg"),
    "macro document": ("docm", "xlsm", "pptm", "xlam", "dotm", "one"),
}
ARCHIVES = ("zip", "rar", "7z", "gz", "tar")

_MONEY_CHANGE = re.compile(
    r"(?:new|updated?|chang\w+|revised|different|alternative|switch\w*)\W+(?:\w+\W+){0,4}?(?:bank(?:s|ing)?\b(?! (?:holiday|statement|hours|branch|card|manager))|account (?:details|number|information)|"
    r"remittance|payment (?:details|instructions)|wir(?:e|ing) (?:details|instructions)|iban|routing|ach|sort code)"
    r"|(?:bank\w*|account (?:details|number|information)|remittance|payment (?:details|instructions)|wiring|wire (?:details|instructions)|iban|routing)"
    r"\W+(?:\w+\W+){0,5}?(?:ha(?:s|ve) (?:been )?(?:chang|updat)\w+|(?:is|are) (?:new|changing)|changed|updated)"
    r"|(?:nouvel\w*|nouveau\w*|chang\w+|modifi\w+)\W+(?:\w+\W+){0,4}?(?:rib|iban|coordonn[ée]es bancaires|compte bancaire)"
    r"|(?:nuev\w+|cambi\w+|actualiz\w+)\W+(?:\w+\W+){0,4}?(?:cuenta bancaria|datos bancarios|iban)"
    r"|(?:neue\w*|ge[äa]nder\w+|aktualisiert\w*)\W+(?:\w+\W+){0,4}?(?:bankverbindung|bankdaten|iban|konto\w*)", re.I)
_NEGATED = re.compile(r"\b(?:not|never|no|unchanged|hasn'?t|haven'?t|isn'?t|aren'?t|won'?t)\b", re.I)
_PAYROLL = re.compile(r"(?:change|update|switch|modify)\W+(?:\w+\W+){0,5}?(?:direct deposit|payroll|salary|pay ?check)|"
                      r"(?:direct deposit|payroll|salary)\W+(?:\w+\W+){0,6}?(?:change|update|new account|new bank)", re.I)
_PAY_NOW = re.compile(r"\b(?:wire|transfer|payment|invoice|remit\w*|pay)\b", re.I)
_GIFT = re.compile(r"\bgift ?cards?\b|\b(?:itunes|steam|google play|amazon|apple) cards?\b|scratch (?:off )?the (?:back|code)", re.I)
_URGENT = re.compile(r"\b(?:urgent\w*|immediately|asap|right away|today|within (?:\d+|one|two|24|48) hours?|final notice|act now|"
                     r"will be (?:suspended|deactivated|closed|terminated)|before (?:noon|close of business|end of day|eod|cob)|overdue)\b", re.I)
_SECRET = re.compile(r"\b(?:confidential|keep this (?:between|private|quiet)|don'?t (?:tell|mention|discuss)|do not (?:tell|mention|discuss)|"
                     r"discreet\w*|between us)\b", re.I)
_NO_CALL = re.compile(r"(?:can'?t|cannot|unable to|not able to|won'?t be able to)\W+(?:\w+\W+){0,3}?(?:talk|call|phone|take calls|speak)|"
                      r"(?:only|just) (?:reply|respond) (?:by|via|to this) e?-?mail|phone (?:lines? )?(?:is|are) down", re.I)
_BUSY = re.compile(r"(?:in|entering) (?:a )?meetings?\b", re.I)
_LOGIN = re.compile(r"(?:verify|confirm|validate|update|re-?activate|restore|keep)\W+(?:\w+\W+){0,4}?(?:account|password|identity|mailbox|credentials|access)|"
                    r"(?:sign|log) ?in (?:to|below|here)|password (?:\w+ ){0,3}expir\w+|(?:storage|mailbox) (?:\w+ ){0,3}full|"
                    r"(?:voicemail|voice message|document|file|fax) (?:\w+ ){0,5}(?:waiting|shared|received|ready|review)", re.I)
_DEVICE_CODE = re.compile(r"microsoft\.com/(?:devicelogin|link)|aka\.ms/devicelogin|login\.microsoftonline\.com/common/oauth2/deviceauth|"
                          r"google\.com/device\b", re.I)
_CODE = re.compile(r"\bcode\b", re.I)
_PASTE_URL = re.compile(r"(?:copy|paste|drag|send)\W+(?:\w+\W+){0,8}?(?:url|link|address bar|localhost)|localhost[:/]", re.I)
_RUN = re.compile(r"(?:press|hit)\W+(?:the )?(?:windows|win|⊞)\W*(?:key)?\W*(?:\+|and|plus)\W*r\b|ctrl\W*\+\W*v|paste (?:it |this )?(?:in|into) (?:the )?(?:run|terminal|powershell)", re.I)
_QR = re.compile(r"\bqr[- ]?code\b|scan (?:the|this) (?:code|image)", re.I)
_REPLY = re.compile(r"^\s*(?:re|aw|sv|antw|res)\s*:", re.I)
_DOMAIN = re.compile(r"\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})\b", re.I)
_URL = re.compile(r"\bhttps?://[^\s<>\"')\]]+", re.I)


@dataclass
class Reason:
    weight: int  # 3 is enough on its own, 2 is serious, 1 adds to the picture
    title: str
    why: str


@dataclass
class _Links(HTMLParser):
    """Visible text and links of an HTML body. Nothing is rendered or fetched."""

    links: list[tuple[str, str]] = field(default_factory=list)
    text: list[str] = field(default_factory=list)
    _href: str | None = None
    _label: list[str] = field(default_factory=list)
    _skip: int = 0
    images: int = 0
    forms: int = 0

    def __post_init__(self) -> None:
        super().__init__(convert_charrefs=True)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        names = {k: v or "" for k, v in attrs}
        if tag in ("style", "script"):
            self._skip += 1
        elif tag == "a" and names.get("href"):
            self._href, self._label = names["href"], []
        elif tag == "img":
            self.images += 1
        elif tag == "form":
            self.forms += 1
        elif tag in ("br", "p", "div", "tr", "li"):
            self.text.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag in ("style", "script"):
            self._skip = max(0, self._skip - 1)
        elif tag == "a" and self._href is not None:
            self.links.append((self._href, " ".join("".join(self._label).split())))
            self._href = None

    def handle_data(self, data: str) -> None:
        if self._skip:
            return
        self.text.append(data)
        if self._href is not None:
            self._label.append(data)


def _domain(address: str) -> str:
    return address.rsplit("@", 1)[1].strip(" >.").lower() if "@" in address else ""


def _base(host: str) -> str:
    """The registrable part of a host, good enough to compare two: 'mail.acme.co.uk' -> 'acme.co.uk'."""
    parts = host.lower().strip(".").split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in ("co", "com", "org", "net", "ac", "gov"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _host(url: str) -> str:
    try:
        return (urlsplit(url.strip()).hostname or "").lower()
    except ValueError:
        return ""


def _unwrap(url: str) -> str:
    """The real target behind Microsoft Safe Links, which rewrites every link in the mail it protects."""
    if _host(url).endswith(".safelinks.protection.outlook.com"):
        match = re.search(r"[?&]url=([^&]+)", url)
        if match:
            return unquote(match.group(1))
    return url


def _header(message: EmailMessage, name: str) -> str:
    try:
        return one_line(message.get(name) or "", 600)
    except (ValueError, IndexError, TypeError, AttributeError):  # the library gives up on some hostile headers
        return ""


def _addresses(message: EmailMessage, name: str) -> list[tuple[str, str]]:
    return [(one_line(n, 200), a.strip().lower()) for n, a in getaddresses([_header(message, name)]) if "@" in a]


def _auth(message: EmailMessage) -> dict[str, str]:
    """SPF, DKIM and DMARC results from the newest Authentication-Results header: the one your own mail server added."""
    try:
        values = [str(v) for v in message.get_all("Authentication-Results") or []]
    except (ValueError, IndexError, TypeError, AttributeError):
        values = []
    results: dict[str, str] = {}
    for method, outcome in re.findall(r"\b(spf|dkim|dmarc|compauth)\s*=\s*([a-z]+)", values[0] if values else "", re.I):
        results.setdefault(method.lower(), outcome.lower())
    return results


def _bodies(message: EmailMessage) -> tuple[str, str, list[dict[str, Any]]]:
    plain, rich, files = [], [], []
    for part in message.walk():
        if part.is_multipart():
            continue
        name = one_line(part.get_filename() or "", 200)
        kind = part.get_content_type()
        try:
            payload = part.get_payload(decode=True) or b""
        except (ValueError, AssertionError, LookupError):
            payload = b""
        if name or part.get_content_disposition() == "attachment":
            files.append({"name": name or "(no name)", "type": kind, "size": len(payload),
                          "sha256": hashlib.sha256(payload).hexdigest()})
            if kind == "text/calendar":
                plain.append(_decode(part, payload))
        elif kind == "text/html":
            rich.append(_decode(part, payload))
        elif kind in ("text/plain", "text/calendar"):
            plain.append(_decode(part, payload))
    return "\n".join(plain)[:MAX_TEXT], "\n".join(rich)[:MAX_TEXT * 3], files[:100]


def _decode(part: Any, payload: bytes) -> str:
    try:
        return payload.decode(part.get_content_charset() or "utf-8", "replace")
    except (LookupError, ValueError):
        return payload.decode("utf-8", "replace")


def _imitation(host: str, trusted: set[str]) -> tuple[int, str, str] | None:
    """(weight, real name, why) when a domain imitates one you deal with, or a brand fraudsters copy.

    Brands get the narrower test: microsoft.net, amazon.co.uk, strike.com and onmicrosoft.com are all real.
    """
    base = _base(host)
    if not base or base in {_base(t) for t in trusted} or base in BRANDS:
        return None
    for real in sorted(trusted):
        why = imitates(base, _base(real))
        if why:
            return (2 if "different ending" in why else 3), real, why
    for real in BRANDS:
        why = imitates(base, real)
        if why and (why.startswith(("look-alike", "the real name")) or why.startswith("1 ") and len(real.split(".")[0]) >= 8):
            return 3, real, why
    return None


def _asked(pattern: re.Pattern[str], text: str) -> re.Match[str] | None:
    """The first match that isn't denied: 'our bank details have not changed' is the opposite of a request."""
    return next((m for m in pattern.finditer(text) if not _NEGATED.search(m.group(0))), None)


def looks_like_message(data: bytes) -> bool:
    head = data[:8000].decode("latin-1")
    return bool(re.search(r"^(from|to|subject|received|date|mime-version|return-path|delivered-to)\s*:", head, re.I | re.M))


def check(data: bytes, known: tuple[str, ...] = ()) -> dict[str, Any]:
    """Judge one message: raw .eml bytes, or just pasted text. ``known`` are domains you really deal with."""
    if len(data) > MAX_BYTES:
        raise ValueError("The message is over 25 MB.")
    if data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        raise ValueError("This is an Outlook .msg file, which Case Zero doesn't read. In Outlook, open the message and save it "
                         "as .eml, or drag it to your desktop from Outlook on the web.")
    full = looks_like_message(data)
    if full:
        try:
            message = message_from_bytes(data, policy=policy.default)
        except (MessageError, ValueError) as exc:
            raise ValueError(f"The message could not be read: {exc}") from exc
        plain, rich, files = _bodies(message)
    else:
        message, plain, rich, files = EmailMessage(), data[: MAX_TEXT * 4].decode("utf-8", "replace")[:MAX_TEXT], "", []

    parser = _Links()
    try:
        parser.feed(rich)
        parser.close()
    except (ValueError, AssertionError):
        pass
    body = plain + "\n" + "".join(parser.text)
    subject = _header(message, "Subject")
    text = f"{subject}\n{body}"

    sender_name, sender = (_addresses(message, "From") or [("", "")])[0]
    reply_to = (_addresses(message, "Reply-To") or [("", "")])[0][1]
    to = [a for _, a in _addresses(message, "To") + _addresses(message, "Cc")]
    own = {_domain(a) for a in to} - FREEMAIL - {""}
    trusted = {d.lower().lstrip("@") for d in known} | own
    auth = _auth(message)
    domain = _domain(sender)
    passes = auth.get("dmarc") == "pass" or (auth.get("dkim") == "pass" and auth.get("dmarc") in (None, "none", "bestguesspass"))

    reasons: list[Reason] = []

    def add(weight: int, title: str, why: str) -> None:
        if title not in {r.title for r in reasons}:
            reasons.append(Reason(weight, title, why))

    # ---- who really sent it
    if auth.get("dmarc") == "fail" or (auth.get("compauth") == "fail"):
        add(3, "The sender's address is forged", f"{domain or 'The sender'} publishes rules for who may send as it, and this message broke them.")
    elif auth.get("spf") in ("fail", "softfail") and auth.get("dkim") in (None, "none", "fail"):
        add(2, "The sender could not be verified", f"It came from a server that {domain or 'the sender'} doesn't list, and it has no valid signature.")
    if sender and sender in to and not passes:
        add(3, "It claims to be from you", "The From address is your own. Mail you didn't send to yourself is a known trick for getting past filters.")
    elif domain and domain in own and full and not passes and auth:
        add(2, "It claims to be internal but isn't verified", f"It uses your own domain, {domain}, without passing the checks your real mail passes.")
    copied = _imitation(domain, trusted - {domain})
    if copied:
        add(copied[0], "The sender's domain is an imitation", f"{domain} is made to look like {copied[1]}: {copied[2]}.")
    if sender_name:
        shown = re.search(r"[\w.+-]+@([\w-]+\.[\w.-]+)", sender_name)
        if shown and _base(shown.group(1)) != _base(domain):
            add(3, "The name hides a different address", f"The name shows {shown.group(0)}, but the message came from {sender}.")
        elif domain in FREEMAIL and re.search(r"\b(?:ceo|cfo|president|director|payroll|hr|accounts?|billing|help ?desk|support|microsoft|docusign|paypal)\b", sender_name, re.I):
            add(2, "A company name on a free address", f"'{sender_name}' writes from {domain}, a free mail service.")
    if mixed_script(sender_name) or mixed_script(sender):
        add(3, "Look-alike letters in the sender", "The sender's name or address mixes alphabets to imitate another name.")
    if reply_to and _base(_domain(reply_to)) != _base(domain):
        bad = _domain(reply_to) in FREEMAIL or any(imitates(_domain(reply_to), d) for d in trusted | {domain} if d)
        add(3 if bad and domain not in FREEMAIL else 1, "Your reply would go to someone else",
            f"It says it is from {sender}, but a reply goes to {reply_to}.")
    if full and _REPLY.search(subject) and not (_header(message, "In-Reply-To") or _header(message, "References")):
        add(2, "It pretends to be a reply", "The subject starts with 'RE:', but the message isn't part of any earlier conversation.")

    # ---- what it wants
    change = _asked(_MONEY_CHANGE, text)
    payroll = _asked(_PAYROLL, text)
    if change:
        add(2, "It changes where money goes", f"\u201c{one_line(change.group(0), 120)}\u201d. This is the single most common line in invoice fraud, and it is sent from real, hacked mailboxes too.")
    if payroll:
        add(2, "It changes where a salary goes", f"\u201c{one_line(payroll.group(0), 120)}\u201d. Payroll fraud starts with exactly this request.")
    if _GIFT.search(text):
        add(3 if _URGENT.search(text) or _SECRET.search(text) or _NO_CALL.search(text) else 1, "It asks about gift cards", "No real manager, bank or tax office asks for payment in gift cards.")
    wants_money = bool(change or payroll or _GIFT.search(text) or _PAY_NOW.search(text))
    wants_login = bool(_LOGIN.search(text))
    if _URGENT.search(text) and (wants_money or wants_login):
        add(1, "It rushes you", "Pressure is there to stop you checking.")
    if _SECRET.search(text) and wants_money:
        add(2, "It asks you to keep it quiet", "A request for money that you must not discuss is a classic sign of fraud.")
    if _NO_CALL.search(text) and wants_money:
        add(3 if change or payroll else 2, "It avoids a phone call", "The sender explains in advance why you can't ring them. A call is what would expose them.")
    elif _BUSY.search(text) and wants_money:
        add(1, "It says the sender is busy", "'I'm in a meeting' is often true. It is also how fraudsters keep you from calling.")
    if _DEVICE_CODE.search(body + " ".join(u for u, _ in parser.links)) and _CODE.search(text):
        add(3, "It asks you to enter a sign-in code", "Typing someone else's code on Microsoft's or Google's real page signs them in as you. MFA does not stop it.")
    if _PASTE_URL.search(text) and (wants_login or re.search(r"localhost|address bar", text, re.I)):
        add(3, "It asks you to paste a link after signing in", "That link holds the key to your account. No real service asks for it.")
    if _RUN.search(text):
        add(3, "It asks you to run a command", "Pasting text into Run, Terminal or PowerShell hands over your computer.")
    if _QR.search(text) and (wants_login or wants_money):
        add(2, "It sends you to a QR code", "A QR code moves you to your phone, past your company's protection. Case Zero can't read the code itself.")

    # ---- where it leads
    links = []
    for url, label in [*parser.links, *((u, "") for u in _URL.findall(plain))][:300]:
        target = _unwrap(html.unescape(url))
        host = _host(target)
        if not host:
            continue
        links.append({"host": host, "shown": one_line(label, 120)})
        shown = _DOMAIN.search(label)
        if shown and "." in label and " " not in label.strip() and _base(shown.group(1)) != _base(host):
            add(1 if passes else 2, "A link doesn't go where it says", f"It shows {shown.group(1)} but opens {host}.")
        if re.fullmatch(r"[\d.]+|\[?[0-9a-f:]+\]?", host):
            add(3, "A link goes to a bare number", f"It opens {host}. Real companies use names.")
        if host in SHORTENERS:
            add(1, "A link hides its destination", f"{host} links don't show where they lead.")
        if "xn--" in host:
            add(2, "A link uses look-alike letters", f"{host} is written in another alphabet to resemble a normal name.")
        copied = _imitation(host, trusted)
        if copied:
            add(copied[0], "A link goes to an imitation site", f"{host} is made to look like {copied[1]}: {copied[2]}.")
    if parser.forms:
        add(2, "It has a form inside the email", "Real services never ask you to type a password into an email.")
    for item in files:
        parts = item["name"].lower().rsplit(".", 2)
        ending = parts[-1] if len(parts) > 1 else ""
        kind = next((k for k, endings in RISKY_FILES.items() if ending in endings), None)
        if len(parts) == 3 and kind and parts[1] in ("pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt"):
            add(3, "An attachment hides what it is", f"{item['name']} looks like a document but is a {kind}.")
        elif kind == "web page":
            add(3 if wants_login or wants_money else 2, "An attachment is a web page", f"{item['name']} opens a page on your computer, often a fake sign-in, where no filter can see it.")
        elif kind:
            add(3, f"An attachment is a {kind}", f"{item['name']} can run code when opened.")
        elif ending in ARCHIVES and re.search(r"\bpassword\b", body, re.I):
            add(2, "A locked attachment with its password", "Putting the password in the message keeps virus scanners out.")

    # ---- what it hides
    if ai_directed(text):
        add(3, "It hides instructions for an AI assistant", "Text in this message is written for a mail assistant, not for you. Don't rely on an AI summary of it.")
    if hidden_characters(subject):
        add(2, "Hidden characters in the subject", "Invisible characters are used to slip words past a filter.")

    score = sum(r.weight for r in reasons)
    strong = any(r.weight >= 3 for r in reasons)
    verdict = DANGER if strong or score >= 5 else CAUTION if score >= 2 else CLEAR
    reasons.sort(key=lambda r: -r.weight)
    return {
        "kind": "email",
        "verdict": verdict,
        "headline": HEADLINE[verdict],
        "summary": _summary(verdict, reasons, passes, bool(change or payroll), full),
        "reasons": [{"level": "high" if r.weight >= 3 else "medium" if r.weight == 2 else "low", "title": r.title, "why": r.why} for r in reasons],
        "do": _advice(verdict, wants_money, wants_login, bool(change or payroll)),
        "message": {"from": sender, "from_name": sender_name, "reply_to": reply_to, "to": to[:20], "subject": subject,
                    "date": _header(message, "Date"), "headers_present": full},
        "checks": {"spf": auth.get("spf"), "dkim": auth.get("dkim"), "dmarc": auth.get("dmarc"), "verified_sender": passes},
        "links": [dict(t) for t in {tuple(sorted(l.items())): l for l in links}.values()][:50],
        "attachments": files,
        "limits": _limits(full, auth, parser.images, files),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def _summary(verdict: str, reasons: list[Reason], passes: bool, change: bool, full: bool) -> str:
    if verdict == DANGER:
        return f"This has the marks of fraud. The clearest one: {reasons[0].title[0].lower() + reasons[0].title[1:]}."
    if change:
        return ("The sender checks out, but that only proves which mailbox sent it. If that mailbox was hacked, it would look exactly "
                "like this. Confirm by phone." if passes else "It asks for a change to where money goes. Confirm by phone before you do anything.")
    if verdict == CAUTION:
        return "Nothing here proves fraud, but something doesn't add up. Check with the sender another way."
    return ("Nothing in this message matches a known trick." if full else
            "Nothing in this text matches a known trick, but only the full email shows who really sent it.")


def _advice(verdict: str, money: bool, login: bool, change: bool) -> list[str]:
    steps = []
    if verdict != CLEAR:
        steps.append("Don't reply, click, open or pay yet.")
    if money or change:
        steps.append("Call the person on a number you already have. Don't use a number from this email.")
        steps.append("Already paid? Call your bank's fraud line now and ask for a recall. The first 72 hours matter most.")
    if login and verdict != CLEAR:
        steps.append("Already signed in from a link here? Tell IT now. A password change alone may not be enough.")
    if verdict == DANGER:
        steps.append("Report it to IT with your mail app's Report button, then leave it. Don't delete it: it is evidence.")
    elif verdict == CAUTION and not (money or change):
        steps.append("Ask the sender in person, by phone or in chat whether they sent it.")
    if verdict == CLEAR:
        steps.append("This is not a guarantee. If it ever asks for money or a sign-in, check by phone first.")
    return steps


def _limits(full: bool, auth: dict[str, str], images: int, files: list[dict[str, Any]]) -> list[str]:
    notes = []
    if not full:
        notes.append("Only text was given, so the sender could not be checked. Save the email as .eml for a full answer.")
    elif not auth:
        notes.append("Your mail server left no verification result, so a forged sender can't be ruled out.")
    if images or any(f["type"].startswith("image/") for f in files):
        notes.append("Pictures, and QR codes inside them, are not read.")
    if files:
        notes.append("Attachments are judged by name and type. They are not opened.")
    return notes


def text_report(result: dict[str, Any]) -> str:
    """The answer for a terminal."""
    message = result["message"]
    lines = [result["headline"].upper(), result["summary"], ""]
    if message["headers_present"]:
        lines += [f"  From:    {message['from_name']} <{message['from']}>", f"  Subject: {message['subject']}", ""]
    if result["reasons"]:
        lines.append("Why:")
        lines += [f"  {'!!' if r['level'] == 'high' else ' !' if r['level'] == 'medium' else ' -'} {r['title']}. {r['why']}" for r in result["reasons"]]
        lines.append("")
    lines.append("What to do:")
    lines += [f"  {n}. {step}" for n, step in enumerate(result["do"], 1)]
    if result["limits"]:
        lines += ["", "What this check can't see:"] + [f"  - {note}" for note in result["limits"]]
    return "\n".join(one_line(line, 600) if line.strip() else "" for line in lines)


def to_json(result: dict[str, Any]) -> str:
    return json.dumps(result, indent=2, ensure_ascii=False)
