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
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from casezero.money import imitates
from casezero.safe_text import ai_directed, hidden_characters, mixed_script, one_line

MAX_BYTES = 25 * 1024 * 1024
MAX_TEXT = 200_000
MAX_MANY = 5_000
DANGER, CAUTION, CLEAR = "danger", "caution", "no_red_flags"
HEADLINE = {
    DANGER: "Do not act on this email",
    CAUTION: "Check before you act",
    CLEAR: "No known trick found",
}
FREEMAIL = frozenset("gmail.com googlemail.com outlook.com hotmail.com live.com msn.com yahoo.com ymail.com aol.com icloud.com "
                     "me.com proton.me protonmail.com gmx.com gmx.de gmx.net mail.com zoho.com yandex.com tutanota.com "
                     "web.de orange.fr free.fr laposte.net".split())
BRANDS = ("microsoft.com", "office.com", "microsoftonline.com", "sharepoint.com", "docusign.com", "docusign.net", "adobe.com",
          "google.com", "paypal.com", "dropbox.com", "intuit.com", "quickbooks.com", "amazon.com", "apple.com", "workday.com",
          "myworkday.com", "netflix.com", "fedex.com", "linkedin.com", "stripe.com", "xero.com", "sage.com")
# Names fraud mail borrows. Only whole words count: 'dhl-parcel.example' and 'DHL <x@parcel.example>', not 'sandhl.example'.
BORROWED = frozenset("microsoft office365 m365 outlook sharepoint onedrive docusign adobe google paypal dropbox quickbooks amazon workday netflix "
                     "fedex dhl usps hmrc irs linkedin icloud coinbase norton mcafee geeksquad".split())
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
_OTHER_ACCOUNT = re.compile(r"(?:alternative|different|another|new)\W+(?:\w+\W+)?account\W+(?:for|to receive)\W+(?:\w+\W+){0,3}?(?:payments?|transfers?|invoices?|funds)", re.I)
_MOVE_MONEY = re.compile(r"(?:use|pay (?:in)?to)\W+(?:\w+\W+){0,3}?account\b[^.]{0,80}\binstead\b|(?:account|one) (?:you have )?on file\b[^.]{0,80}\b(?:clos|chang|replac)\w+|"
                         r"\bsafe account\b|(?:pay ?check|wages|salary|pay)\b[^.]{0,40}\b(?:to|into) (?:my|a|the) (?:new|different|other) (?:bank )?account", re.I)
_FORWARD = re.compile(r"(?:cheque|check|deposit|funds)\b[\s\S]{0,160}?(?:forward|send|return|transfer)\W+(?:\w+\W+){0,3}?(?:remain\w+|balance|rest|difference|excess)", re.I)
_NEW_NUMBER = re.compile(r"(?:lost|broke|dropped|changed|new)\W+(?:\w+\W+)?(?:my )?(?:phone|number|mobile)\b", re.I)
_LURE = re.compile(r"(?:new|missed|waiting|pending)\W+(?:\w+\W+)?(?:voice ?mail|voice message|fax|document|secure message)|(?:lawsuit|subpoena|court|legal action|warrant)\b", re.I)
# One line per family of fraud: weight, what to call it, why, and the words that give it away.
_FAMILIES = [(weight, title, why, re.compile(words, re.I)) for weight, title, why, words in (
    (3, "It asks for a wallet's recovery phrase", "Those words are the wallet. Whoever has them takes everything, and no real service needs them.",
     r"(?:\b(?:never|not|don'?t)\W+(?:\w+\W+){0,6}?)?(?:recovery|seed|secret) phrase|\b(?:12|24|twelve|twenty.four)[ -]word"),
    (3, "It promises money from nowhere", "Prizes and inheritances from strangers don't exist. A fee or your personal details are what they are after.",
     r"(?:\bprize\b|lotter\w+|\bdraw\b|winner)[\s\S]{0,200}\b(?:fee|claim|release|details)\b|(?:widow|heir|inherit\w*|next of kin|late husband)[\s\S]{0,200}(?:million|fund|receive|chosen)|millions?\b[\s\S]{0,160}\b(?:heir|kin|chosen)\b"),
    (3, "It asks you to move parcels for strangers", "The goods are bought with stolen cards, and your name is on the post.",
     r"(?:receive|accept)\W+(?:\w+\W+){0,3}?(?:parcels?|packages?)[\s\S]{0,120}(?:post|ship|forward|send|re-?label)"),
    (3, "It says you were overpaid", "Check your own account, not a screenshot. The 'mistake' never arrived, or it will bounce after you pay it back.",
     r"(?:paid (?:you )?(?:twice|too much)|over-?pa(?:id|yment))[\s\S]{0,160}(?:send|pay|return|transfer|refund)"),
    (2, "It sends the money somewhere unusual", "A bank problem and a new place to pay is how deposits and house purchases are stolen.",
     r"(?:balance|funds|deposit|payment|money)\W+(?:\w+\W+)?(?:should|must|needs? to|has to)\W+(?:now )?(?:go|be (?:sent|paid|wired|made))\W+(?:\w+\W+)?to\b"),
    (2, "It wants a deposit for something you haven't seen", "An owner who is always abroad is the oldest rental fraud there is.",
     r"(?:abroad|overseas|out of the country)[\s\S]{0,200}\b(?:deposit|keys)\b"),
    (2, "It asks for a list of who owes you money", "Fraudsters use that list to send your customers fake invoices.",
     r"(?:aging|ageing|unpaid|outstanding|receivable)\w*[\s\S]{0,80}(?:report|balances?|contact|list)[\s\S]{0,60}(?:e-?mails?|contacts?|customers)|customers with (?:unpaid|outstanding)"),
    (2, "A personal plea for money", "Affection first, then a ticket, a bill or a fee. Talk to someone you trust before sending anything.",
     r"(?:miss(?:ing)? you|my love|dear(?:est)?|darling|fly to you|visit you)\b[\s\S]{0,300}(?:help with|pay for|need)\W+(?:\w+\W+){0,4}?(?:ticket|visa|fee|bill|hospital)"),
    (2, "It offers easy profit as a middleman", "There is no buyer. You pay for the first order and both sides vanish.",
     r"(?:middle ?man|intermediary|business proposal)[\s\S]{0,240}(?:profit|double|commission|buy|percent|%)"),
    (2, "It chases a bill with a threat", "Made-up invoices rely on someone paying to make them stop. Match it to an order first.",
     r"\b(?:unpaid|overdue|outstanding)\b[\s\S]{0,160}\b(?:collections?|legal action|court|bailiff)\b"),
)]
_LINK_BAIT = re.compile(r"shared (?:\W?[^\n]{1,80}\W)?(?:a (?:file|document|folder)|with you|\W[^\n]{1,60}\.\w{3,4})|quarantin\w+|(?:salary|bonus|review|pay)\W+(?:\w+\W+){0,2}?(?:letter|plan|increase)|"
                        r"(?:approve|grant|accept)\W+(?:\w+\W+){0,3}?(?:permissions?|consent|access)|will be removed|(?:violat|breaks? our)\w*", re.I)
_NEGATED = re.compile(r"\b(?:not|never|no|unchanged|hasn'?t|haven'?t|isn'?t|aren'?t|won'?t)\b", re.I)
_PAYROLL = re.compile(r"(?:change|update|switch|modify)\W+(?:\w+\W+){0,5}?(?:direct deposit|payroll|salary|pay ?check)|"
                      r"(?:direct deposit|payroll|salary)\W+(?:\w+\W+){0,6}?(?:change|update|new account|new bank)", re.I)
_PAY_NOW = re.compile(r"\b(?:wire|transfer|payment|invoice|remit\w*|pay)\b", re.I)
_GIFT = re.compile(r"\bgift ?cards?\b|\b(?:itunes|steam|google play|amazon|apple) cards?\b|scratch (?:off )?the (?:back|code)", re.I)
_GIFT_ORDER = re.compile(r"(?:buy|get|purchase|pick up|need|send|grab|arrange)\W+(?:\w+\W+){0,6}?(?:gift|itunes|steam|google play|amazon|apple) ?cards?\b|scratch (?:off )?the (?:back|code)", re.I)
_SEND_MONEY = re.compile(r"(?:process|make|send|arrange|initiate|complete|release)\W+(?:\w+\W+){0,4}?(?:transfer|wire|payment)\W+(?:of|for)\W+(?:\w+\W+)?[$\u00a3\u20ac]?\d", re.I)
_BLACKMAIL = re.compile(r"(?:recorded|filmed|hacked|footage|video|webcam|camera|browsing|secret)\b[\s\S]{0,400}\b(?:bitcoin|btc|crypto\w*|monero|wallet)\b|"
                        r"\b(?:bitcoin|btc|crypto\w*|monero|wallet)\b[\s\S]{0,400}(?:all your contacts|your (?:family|friends)|publish|expose)", re.I)
_CALLBACK = re.compile(r"(?:did(?: not|n'?t) (?:authori[sz]e|make|place|recogni[sz]e)|to (?:cancel|dispute|stop)|for a refund)\b[\s\S]{0,160}?\+?\(?\d[\d\s().-]{7,}\d|"
                       r"call\b[\s\S]{0,40}?\+?\(?\d[\d\s().-]{7,}\d[\s\S]{0,80}?(?:cancel|dispute|refund)", re.I)
_THREAT = re.compile(r"\b(?:expires? (?:today|tomorrow|soon|in \d+)|will (?:expire|be (?:suspended|deactivated|closed|terminated|locked|deleted|rejected|returned|disabled|blocked|lost))|"
                     r"(?:is|has been|are|was) (?:on hold|held|suspended|locked|limited|restricted|disabled)|unless you|failure to|final notice|(?:unusual|suspicious) (?:sign|log|activity))", re.I)
_CARD = re.compile(r"(?:submit|enter|provide|confirm|update|send|give)\W+(?:\w+\W+){0,4}?(?:card|bank(?:ing)?) (?:details|number|information)", re.I)
_RECORDS = re.compile(r"(?:send|forward|e-?mail|need|share|provide|prepare)\W+(?:\w+\W+){0,6}?(?:w-?2s?\b|p60s?\b|t4 slips|tax forms|payslips|social security|passports?\b|employee (?:list|records|data))", re.I)
_TELL_CODE = re.compile(r"(?:(?:reply|respond|get back)\W+(?:\w+\W+){0,4}?with|(?:send|give|tell|forward|read|text)\W+(?:me|us|back))\W+(?:\w+\W+){0,5}?"
                        r"(?:digit|verification|security|sign-?in|log-?in|one-?time|sms|authenticat\w+)\W+(?:\w+\W+)?code", re.I)
_URGENT = re.compile(r"\b(?:urgent\w*|immediately|asap|right away|today|within (?:\d+|one|two|24|48) hours?|final notice|act now|"
                     r"will be (?:suspended|deactivated|closed|terminated)|before (?:noon|close of business|end of day|eod|cob)|overdue)\b", re.I)
_SECRET = re.compile(r"\b(?:confidential|keep this (?:between|private|quiet)|don'?t (?:tell|mention|discuss)|do not (?:tell|mention|discuss)|"
                     r"discreet\w*|between us|(?:to|with) (?:nobody|no one)(?: else)?|tell (?:nobody|no one))\b", re.I)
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


def _borrowed(host: str) -> str:
    """The well-known name used as a whole word in someone else's domain, or ''. dhl.de and amazonaws.com are not that."""
    base = _base(host)
    if not base or base in BRANDS or base.split(".")[0] in BORROWED:
        return ""
    return next((word for word in re.split(r"[.-]", host) if word in BORROWED), "")


def _claims_brand(name: str, domain: str) -> str:
    """The well-known name a sender's name opens with, when the domain isn't that company's."""
    first = re.match(r"\W*(\w+)", name.lower())
    word = first.group(1) if first else ""
    label = _base(domain).split(".")[0]
    return word if word in BORROWED and not (label.startswith(word) and "-" not in label) and _base(domain) not in BRANDS else ""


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
        elif domain in FREEMAIL and re.search(r"(?:^|[._-])(?:ceo|cfo|exec|office|president|director|payroll|billing|helpdesk|support)(?:$|[._\d-])", sender.split("@")[0], re.I):
            add(2, "A job title on a free address", f"{sender} is a free mail address dressed up as a work one.")
        elif domain in FREEMAIL and re.search(r"\b(?:ceo|cfo|president|director|payroll|hr|accounts?|billing|help ?desk|support|microsoft|docusign|paypal)\b", sender_name, re.I):
            add(2, "A company name on a free address", f"'{sender_name}' writes from {domain}, a free mail service.")
        claimed = _claims_brand(sender_name, domain) if domain and domain not in FREEMAIL else ""
        if claimed and domain not in trusted:
            add(2, "It uses a well-known name from another address", f"The name says '{one_line(sender_name, 60)}', but it was sent from {domain}.")
    if mixed_script(sender_name) or mixed_script(sender):
        add(3, "Look-alike letters in the sender", "The sender's name or address mixes alphabets to imitate another name.")
    if reply_to and _base(_domain(reply_to)) != _base(domain):
        bad = _domain(reply_to) in FREEMAIL or any(imitates(_domain(reply_to), d) for d in trusted | {domain} if d)
        add(3 if bad and domain not in FREEMAIL else 1, "Your reply would go to someone else",
            f"It says it is from {sender}, but a reply goes to {reply_to}.")
    if full and _REPLY.search(subject) and not (_header(message, "In-Reply-To") or _header(message, "References")):
        add(2, "It pretends to be a reply", "The subject starts with 'RE:', but the message isn't part of any earlier conversation.")

    # ---- what it wants
    change = _asked(_MONEY_CHANGE, text) or _asked(_OTHER_ACCOUNT, text) or _asked(_MOVE_MONEY, text)
    payroll = _asked(_PAYROLL, text)
    if change:
        add(2, "It changes where money goes", f"\u201c{one_line(change.group(0), 120)}\u201d. This is the single most common line in invoice fraud, and it is sent from real, hacked mailboxes too.")
    if payroll:
        add(2, "It changes where a salary goes", f"\u201c{one_line(payroll.group(0), 120)}\u201d. Payroll fraud starts with exactly this request.")
    blackmail = bool(_BLACKMAIL.search(text) and re.search(r"\b(?:your?|you've)\b", text, re.I) and re.search(r"\b(?:send|pay|transfer|deposit)\b", text, re.I)
                     and re.search(r"\b(?:i|we)\b", text, re.I) and re.search(r"contacts|famil|friends|publish|release|expose|leak|share", text, re.I))
    if blackmail:
        add(3, "It is blackmail", "The same threat is sent to thousands of people, and the sender almost never has anything. Don't pay and don't answer.")
    if _GIFT.search(text):
        add(3 if _GIFT_ORDER.search(text) or _URGENT.search(text) or _SECRET.search(text) or _NO_CALL.search(text) else 1, "It asks about gift cards", "No real manager, bank or tax office asks for payment in gift cards.")
    wants_money = bool(change or payroll or _GIFT.search(text) or _PAY_NOW.search(text))
    wants_login = bool(_LOGIN.search(text))
    if _SEND_MONEY.search(text):
        add(1, "It tells you to send a set amount", "Check it against an order or an invoice you already have.")
    if _CALLBACK.search(text) and re.search(r"[$\u00a3\u20ac]\s?\d|\b(?:charged?|purchase|subscription|renew\w*|refund)\b", text, re.I):
        add(2, "It wants you to ring its own number", "Fake receipts for things you never bought exist to get you on the phone. Look the company up and use the number you find.")
    if _FORWARD.search(text):
        add(3, "It asks you to pass money on", "The first payment bounces days later, and what you sent on was your own money.")
    if _NEW_NUMBER.search(text) and re.search(r"\b(?:pay|send|lend|transfer|bill|money)\b", text, re.I) and re.search(r"\b(?:me|i'll|i will)\b", text, re.I):
        add(2, "A new number and a request for money", "'I lost my phone' explains why the message comes from somewhere new. Ring the old number.")
    for weight, title, why, words in _FAMILIES:
        # "no heir" is part of that story, not a denial of it
        if words.search(text) if "nowhere" in title else _asked(words, text):
            add(weight, title, why)
    if (_LURE.search(text) or _LINK_BAIT.search(text)) and (parser.links or _URL.search(plain)) and not passes:
        add(2, "It uses curiosity or fear to get a click", "A voicemail, a shared file, a pay letter or a warning behind a link is a common way to a fake sign-in.")
    if _asked(_CARD, text):
        add(2, "It asks for card or bank details", "Type these only on a site you opened yourself, never from a message.")
    if _asked(_RECORDS, text):
        add(2, "It asks for staff records", "Tax forms and ID are stolen to file false refunds and open accounts. Confirm in person first.")
    if _asked(_TELL_CODE, text):
        add(3, "It asks you to hand over a sign-in code", "Nobody real asks for the code on your phone. Whoever has it can sign in as you.")
    if _THREAT.search(text) and (parser.links or _URL.search(plain)) and not passes:
        add(2, "It threatens a loss and gives you a link", "Something expires, is blocked or is on hold, and the only way out is this link. Go to the site yourself instead.")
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
        borrowed = _borrowed(host) if _base(host) not in {_base(t) for t in trusted} else ""
        if borrowed:
            add(2, "A link borrows a well-known name", f"{host} has '{borrowed}' in it but belongs to {_base(host)}.")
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

    if [r.title for r in reasons] == ["It rushes you"]:
        reasons = []  # "we received your transfer today" is not pressure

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
        "do": _advice(verdict, wants_money, wants_login, bool(change or payroll), blackmail,
                      _wants(text, bool(links), bool(files), wants_money, wants_login)),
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
    return "That is not the same as safe. This check knows the common tricks, and new wording gets past it. Answer the questions below yourself."


def _wants(text: str, links: bool, files: bool, money: bool, login: bool) -> str:
    """What the message would have the reader do, for when no trick was recognised."""
    asks = [words for wanted, words in (
        (money or re.search(r"[$\u00a3\u20ac]\s?\d|\b(?:fee|deposit|payable|unpaid)\b", text, re.I), "pay or move money"),
        (login, "sign in"), (links, "open a link"), (files, "open an attachment"),
        (re.search(r"\b(?:send|reply with|give|tell|forward)\b[^.?!]{0,60}\b(?:list|name|address|details|number|copy|code|report)\b", text, re.I), "send information")) if wanted]
    return ", ".join(asks[:-1]) + (" and " if len(asks) > 1 else "") + asks[-1] if asks else ""


def _advice(verdict: str, money: bool, login: bool, change: bool, blackmail: bool = False, wants: str = "") -> list[str]:
    steps = []
    if blackmail:
        return ["Don't pay and don't reply. Paying brings more demands.",
                "If it quotes a password you still use, change it everywhere.",
                "Report it to IT or the police, then leave it. Don't delete it: it is evidence.",
                "If it is about real images of you, or you are under 18, tell someone you trust now. You have done nothing wrong."]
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
        if wants:
            steps.append(f"It seems to want you to {wants}. Don't, until you are sure who is asking.")
        steps.append("Were you expecting it? If not, ask the sender in person, by phone or in chat.")
        steps.append("Does it want money, a code, a sign-in or a file opened? Then check first, on a number you already have.")
        steps.append("Does it feel rushed or odd? Trust that, and show it to someone else before you act.")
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


def check_many(path: Path, known: tuple[str, ...] = ()) -> dict[str, Any]:
    """Every message in a folder of .eml files, or in one .mbox (what Gmail and Thunderbird export)."""
    import mailbox

    if path.is_dir():
        names = sorted(p for p in path.rglob("*") if p.suffix.lower() == ".eml" and p.is_file())
        messages = ((p.relative_to(path).as_posix(), p.read_bytes) for p in names[:MAX_MANY])
        total = len(names)
    else:
        box = mailbox.mbox(path, create=False)
        keys = box.keys()
        messages = ((f"message {n}", lambda key=key: box.get_bytes(key)) for n, key in enumerate(keys[:MAX_MANY], 1))
        total = len(keys)
    counts = {DANGER: 0, CAUTION: 0, CLEAR: 0}
    found, unread = [], []
    for name, read in messages:
        try:
            result = check(read(), known)
        except (OSError, ValueError) as exc:
            unread.append({"message": name, "why": str(exc)})
            continue
        counts[result["verdict"]] += 1
        found.append({"message": name, "verdict": result["verdict"], "from": result["message"]["from"], "subject": result["message"]["subject"],
                      "reasons": [r["title"] for r in result["reasons"]]})
    if not total:
        raise ValueError(f"No emails in {path}. Give a folder of .eml files or one .mbox file.")
    found.sort(key=lambda f: (DANGER, CAUTION, CLEAR).index(f["verdict"]))
    return {"kind": "emails", "checked": len(found), "counts": counts, "messages": found, "unread": unread, "left_out": total - min(total, MAX_MANY)}


def many_report(result: dict[str, Any], show: int = 30) -> str:
    counts, checked = result["counts"], result["checked"]
    questioned = counts[DANGER] + counts[CAUTION]
    lines = [f"{checked:,} email{'' if checked == 1 else 's'} checked. Nothing in them was opened or fetched.", ""]
    lines += [f"  {counts[key]:>6,}  {HEADLINE[key]}" for key in (DANGER, CAUTION, CLEAR)]
    if checked:
        lines += ["", f"It questioned {questioned:,} of {checked:,} ({questioned / checked:.0%}). On a folder of known fraud, the rest are its misses. "
                  "On your ordinary mail, these are its false alarms."]
    flagged = [m for m in result["messages"] if m["verdict"] != CLEAR]
    if flagged:
        lines += ["", "Worth a look:"]
        lines += [f"  {'!!' if m['verdict'] == DANGER else ' !'} {one_line(m['subject'] or '(no subject)', 60)} | {one_line(m['from'], 50)} | {m['reasons'][0]}" for m in flagged[:show]]
        if len(flagged) > show:
            lines.append(f"  and {len(flagged) - show:,} more (--json lists them all)")
    if result["unread"]:
        lines += ["", f"{len(result['unread']):,} could not be read: {one_line(result['unread'][0]['why'], 200)}"]
    if result["left_out"]:
        lines += ["", f"{result['left_out']:,} more were left out: the limit is {MAX_MANY:,} at a time."]
    return "\n".join(lines)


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
