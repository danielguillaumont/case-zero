"""The report for someone who has never done this: what happened, what to do now, and what the words mean.

Everything here restates findings that are already in the case. It adds no judgement of its own, and when the case
says "possible" the sentences say so too.
"""

from __future__ import annotations

from typing import Any

from casezero.safe_text import one_line

SURE = ("confirmed", "likely")
ADMIN = "https://admin.microsoft.com/Adminportal/Home#/users"
ENTRA = "https://entra.microsoft.com"
EXCHANGE = "https://admin.exchange.microsoft.com"
GOOGLE = "https://admin.google.com"

# theme -> (order in the telling, sentence). {who} is the person, {they} the attacker.
THEMES: dict[str, str] = {
    "tricked": "{Who} was led to a fake sign-in page.",
    "helpdesk": "Someone posing as {who} talked the help desk into resetting the password.",
    "chat": "Someone posing as IT support contacted {who} in Teams.",
    "signin": "Someone else signed in as {who}, from a computer {first} has never used.",
    "session": "Someone copied {who}'s signed-in browser session, so no password or phone prompt was needed.",
    "code": "{Who} was tricked into approving the attacker's sign-in with a code.",
    "mfa": "They added their own way to approve sign-ins, so they could come back.",
    "device": "They registered a device of their own to keep access.",
    "app": "An outside app was given access to {who}'s mail. Changing the password does not remove it.",
    "admin": "They changed who has admin rights or weakened a security setting.",
    "rule": "They set a hidden mail rule, so {first} would not see the replies.",
    "forward": "They had {first}'s mail copied to an outside address.",
    "read": "They read mail in bulk.",
    "files": "They opened or shared files.",
    "sent": "They sent email as {who}.",
    "payroll": "They wrote as {first} to have a salary paid into another account.",
    "cover": "They deleted replies and sent mail to hide it.",
    "audit": "They turned off logging, so some of what they did may not be recorded.",
    "mailflow": "They changed how mail is delivered for the whole organization.",
    "delegate": "They gave another account the right to open this mailbox.",
    "pushed": "They sent sign-in prompts to {who}'s phone until one was approved.",
    "ai": "They used Copilot to search {first}'s mail and files.",
    "directory": "They listed everyone in the organization.",
}
_PREFIX = (  # first match wins
    ("signin.session_moved", "session"), ("signin.mfa_fatigue", "pushed"), ("okta.push", "pushed"), ("google.account_security", "mfa"),
    ("google.app_mail", "app"), ("evasion.security", "admin"), ("mailbox.permission", "delegate"), ("signin.device_code", "code"), ("signin.first_party_tool", "code"), ("web.phishing", "tricked"),
    ("identity.helpdesk", "helpdesk"), ("teams.", "chat"), ("identity.mfa", "mfa"), ("okta.factor", "mfa"), ("identity.device", "device"),
    ("identity.oauth", "app"), ("identity.app_cred", "app"), ("google.oauth", "app"), ("identity.privilege", "admin"), ("identity.backdoor", "admin"),
    ("mailbox.suspicious_inbox", "rule"), ("mailbox.rule", "rule"), ("mailbox.external_f", "forward"),
    ("mailbox.forwarding", "forward"), ("google.forward", "forward"), ("graph.mail", "read"), ("mail.bulk", "read"), ("app.mailbox", "read"),
    ("files.", "files"), ("mail.payroll", "payroll"), ("mail.send", "sent"), ("mail.mass", "sent"), ("mail.cover", "cover"), ("evasion.audit", "audit"),
    ("mailflow.", "mailflow"), ("copilot.", "ai"), ("graph.directory", "directory"), ("signin.", "signin"), ("google.account_warning", "signin"), ("pivot.", "signin"),
    ("okta.", "signin"),
)
APP_STORY = {"signin": "Someone signed in as the application {who}, using its secret, from a network it has never used.",
             "read": "They used it to read mail from several mailboxes."}

# Words in a fix -> (key, plain instruction, portal, where to click). First match wins; {who} is filled per account.
PLACES: tuple[tuple[str, str, str, str, str], ...] = (
    ("Revoke all sessions", "signout", "Sign {who} out everywhere", ADMIN, "Microsoft 365 admin center, Active users, pick the person, Account tab, Sign out of all sessions"),
    ("Reset the password", "password", "Give {who} a new password", ADMIN, "Microsoft 365 admin center, Active users, pick the person, Reset password. Tell them by phone, not by email"),
    ("Remove inbox rule", "rule", "Delete the hidden mail rule in {who}'s mailbox", "https://outlook.office.com/mail/options/mail/rules", "Outlook on the web as that person, Settings, Mail, Rules"),
    ("Turn off external forwarding", "forward", "Stop {who}'s mail being copied out", ADMIN, "Microsoft 365 admin center, Active users, pick the person, Mail tab, Manage email forwarding"),
    ("MFA method", "mfa", "Remove the sign-in approval the attacker added for {who}", ENTRA, "Entra admin center, Users, pick the person, Authentication methods"),
    ("own MFA methods", "mfa", "Remove the sign-in approval the attacker added for {who}", ENTRA, "Entra admin center, Users, pick the person, Authentication methods"),
    ("consent grant", "app", "Remove the app that was given access to {who}'s mail", ENTRA, "Entra admin center, Enterprise apps, pick the app, Properties, turn off sign-in, then delete it"),
    ("credentials and owners", "appkey", "Remove the keys the attacker added to an app", ENTRA, "Entra admin center, App registrations, pick the app, Certificates and secrets"),
    ("current secrets", "appkey", "Replace the secret of the application {who}", ENTRA, "Entra admin center, App registrations, pick the app, Certificates and secrets"),
    ("Delete the device", "device", "Delete the device the attacker registered for {who}", ENTRA, "Entra admin center, Devices, All devices"),
    ("role or policy", "admin", "Undo the admin changes", ENTRA, "Entra admin center, Audit logs, then Roles and admins"),
    ("backdoor account", "backdoor", "Delete the account the attacker created", ADMIN, "Microsoft 365 admin center, Active users"),
    ("mail flow rule", "flow", "Remove the organization-wide mail rule the attacker added", EXCHANGE, "Exchange admin center, Mail flow, Rules"),
    ("inbound connector", "flow2", "Remove the mail connector the attacker added", EXCHANGE, "Exchange admin center, Mail flow, Connectors"),
    ("auditing back on", "audit", "Turn logging back on", "https://purview.microsoft.com", "Purview portal, Audit"),
    ("sharing links", "links", "Delete the file links the attacker made", "https://admin.microsoft.com/sharepoint", "SharePoint admin center, Active sites, the person's OneDrive"),
    ("Okta sessions", "okta", "Sign {who} out of Okta and reset their sign-in approvals", "https://login.okta.com", "Okta admin console, Directory, People, pick the person, More actions"),
    ("sign-in cookies", "gcookies", "Sign {who} out of Google and give them a new password", GOOGLE, "Google Admin console, Directory, Users, pick the person, Security"),
    ("Turn off the forwarding and remove", "gforward", "Stop {who}'s mail being forwarded and delete the filter", "https://mail.google.com", "Gmail as that person, Settings, Forwarding, then Filters"),
    ("Revoke the access token", "gapp", "Remove the app that was given access to {who}'s mail", GOOGLE, "Google Admin console, Directory, Users, pick the person, Security, Connected applications"),
    ("recovery email", "grecovery", "Check {who}'s recovery email and phone", GOOGLE, "Google Admin console, Directory, Users, pick the person, Security"),
    ("Isolate the host", "host", "Take the computer {who} off the network", "", "Unplug the cable and turn off Wi-Fi. Leave it switched on"),
)

WHY = {  # where the technical reason would need explaining
    "signout": "Until you do this, whoever got in stays signed in, even after a new password.",
    "password": "The attacker may know the old one.",
    "rule": "It hides replies, so nobody notices.",
    "mfa": "It would let them straight back in.",
    "app": "It can open the mail without any password.",
    "host": "It stops whatever is running from reaching the attacker.",
}

TERMS = {
    "session": "What keeps you signed in, so you don't type your password every time. Whoever copies it is signed in as you.",
    "sign-in approval": "The code or phone prompt after your password. Also called MFA or two-step verification.",
    "mail rule": "An automatic instruction in a mailbox, such as 'move this to a folder'. Attackers use it to hide replies.",
    "IP address": "The number that shows which connection a computer used. It points to a place or company, not to a person.",
    "app access": "Permission you give another program to open your mail. It keeps working after a password change.",
    "admin center": "The website where whoever runs your company's email manages accounts.",
}


def name_of(user: str | None) -> str:
    """'quinn.larsen@x' -> 'Quinn Larsen'. Falls back to the address as written."""
    text = one_line(user or "", 120)
    if text.startswith(("app:", "host:")):
        return text.split(":", 1)[1]
    local = text.split("@")[0]
    words = [w for w in local.replace("_", ".").replace("-", ".").split(".") if w]
    return " ".join(w.capitalize() for w in words) if len(words) > 1 and all(w.isalpha() for w in words) else text or "an unnamed account"


def _theme(detection: str) -> str | None:
    return next((theme for prefix, theme in _PREFIX if detection.startswith(prefix)), None)


def _story(account: dict[str, Any]) -> list[dict[str, Any]]:
    who = name_of(account["user"])
    is_app = (account["user"] or "").startswith("app:")
    first = who.split()[0] if "@" not in who and not is_app else who
    told: dict[str, dict[str, Any]] = {}
    for item in account["storyline"]:
        theme = _theme(item.get("detection") or "")
        if not theme or item["severity"] == "low" or theme in told:
            continue
        text = (APP_STORY.get(theme) if is_app else None) or THEMES[theme]
        told[theme] = {"at": item["timestamp"], "text": text.replace("{who}", who).replace("{Who}", who).replace("{first}", first), "evidence": item["evidence"][:3], "theme": theme}
    if "session" in told:  # the stolen session is the sign-in; don't tell it twice
        told.pop("signin", None)
    touched = account["answers"].get("touched") or {}
    if "read" in told and not is_app and touched.get("mail_reads"):
        told["read"]["text"] = f"They read mail in bulk ({touched['mail_reads']:,} recorded reads)."
    if "sent" in told and touched.get("emails_sent"):
        n = touched["emails_sent"]
        told["sent"]["text"] = f"They sent {n:,} email{'s' if n != 1 else ''} as {first}."
    return sorted(told.values(), key=lambda s: s["at"])


def explain(case: dict[str, Any], limit: int = 3) -> dict[str, Any]:
    """{'headline', 'people': [{'who', 'sure', 'story'}], 'steps': [...], 'terms': {...}}"""
    affected = [a for a in case["accounts"] if a["verdict"] in (*SURE, "possible")]
    affected.sort(key=lambda a: a["verdict"] not in SURE)
    outside = _outside(case)
    if not affected and outside:
        return {"headline": outside[0]["headline"], "detail": "No account was broken into, as far as these logs show. The danger is the money and the click.",
                "people": [], "more": 0, "steps": [s for o in outside for s in o["steps"]], "terms": {}}
    if not affected:
        return {"headline": "We found no sign that anyone broke in.",
                "detail": "That is good news, not a guarantee. The report lists what these logs can't show.",
                "people": [], "more": 0, "steps": [], "terms": {}}
    sure = [a for a in affected if a["verdict"] in SURE]
    names = [name_of(a["user"]) for a in (sure or affected)]
    listed = names[0] if len(names) == 1 else f"{', '.join(names[:3][:-1])} and {names[:3][-1]}" if len(names) <= 3 else f"{names[0]}, {names[1]} and {len(names) - 2} others"
    headline = (f"Someone got into {listed}'s account{'s' if len(names) > 1 else ''}." if sure else
                f"Something unusual happened in {listed}'s account{'s' if len(names) > 1 else ''}. It may be harmless.")
    people = [{"who": name_of(a["user"]), "user": a["user"], "sure": a["verdict"] in SURE, "story": _story(a)} for a in affected[:limit]]
    terms = {"IP address", "admin center"}
    themes = {s["theme"] for p in people for s in p["story"]}
    terms |= {t for t, when in (("session", {"session", "signin", "code"}), ("sign-in approval", {"mfa", "session"}), ("mail rule", {"rule", "forward"}),
                                ("app access", {"app"})) if themes & when}
    return {"headline": headline, "detail": "", "people": people, "more": max(0, len(affected) - limit),
            "steps": _steps(case, sure or affected), "terms": {t: TERMS[t] for t in TERMS if t in terms}}


def _outside(case: dict[str, Any]) -> list[dict[str, Any]]:
    """Fraud that needs no stolen account: a look-alike domain writing about money, or mail forged as your own."""
    found = []
    for look in (case.get("money") or {}).get("lookalikes") or []:
        if look["severity"] != "high":
            continue
        real, fake = one_line(look["imitates"], 80), one_line(look["domain"], 80)
        staff = ", ".join(name_of(s) for s in look["staff"][:3]) or "the people who got the mail"
        found.append({"headline": f"Someone is posing as {real} and writing to you about money.", "steps": [
            {"do": f"Stop any payment or bank change that came from {fake}", "why": f"{fake} is not {real}. It was made to look like it.",
             "where": f"Ask {staff} what was agreed", "url": ""},
            {"do": f"Phone {real} and check the bank details you have for them", "why": "They may not know that someone is using their name.",
             "where": "Use a phone number you already have, never one from an email", "url": ""},
            {"do": "Already paid? Call your bank's fraud line now and ask for a recall", "why": "The first 72 hours give the best chance.",
             "where": "To get a script for the call, run: case-zero recall", "url": ""}]})
    for f in case["findings"]:
        if f["detection"] == "mail.direct_send_spoof":
            people = ", ".join(name_of(r) for r in f["facts"]["recipients"][:4])
            found.append({"headline": "Someone is sending your staff email that pretends to come from your own company.", "steps": [
                {"do": f"Ask {people} whether they opened \u201c{one_line(f['facts']['subject'], 100)}\u201d", "why": "If anyone signed in from it, treat their account as stolen.",
                 "where": "Ask in person or by phone", "url": ""},
                {"do": "Ask your IT person to turn off Direct Send", "why": "It lets anyone deliver mail as you without a password.",
                 "where": "The command is in this report under Spoofed", "url": ""}]})
            break
    return found


def _steps(case: dict[str, Any], accounts: list[dict[str, Any]]) -> list[dict[str, str]]:
    steps: list[dict[str, str]] = []
    sure = accounts[0]["verdict"] in SURE
    if not sure:
        steps.append({"do": f"Ask {name_of(accounts[0]['user'])}, by phone or in person, whether this was them", "why": "If it was, nothing else is needed.",
                      "where": "The details and times are below", "url": ""})
    calls = (case.get("money") or {}).get("counterparties") or []
    if calls:
        who = ", ".join(one_line(c["party"], 80) for c in calls[:3]) + (f" and {len(calls) - 3} more" if len(calls) > 3 else "")
        steps.append({"do": f"Phone these people: do not pay, and have you paid already? {who}",
                      "why": "They got a payment email from the attacker. If money was sent, the bank has the best chance in the first 72 hours.",
                      "where": "Use a phone number you already have, never one from an email", "url": ""})
    for account in accounts:
        if any(f.get("detection") == "mail.payroll_change" for f in account["storyline"]):
            steps.append({"do": f"Phone payroll and stop any change to {name_of(account['user'])}'s pay details", "why": "The attacker asked for the salary to go to another account.",
                          "where": "Check the next pay run before it goes out", "url": ""})
    grouped: dict[str, dict[str, Any]] = {}
    rest = 0
    for account in accounts:
        who = name_of(account["user"])
        for fix in account["remediation"]:
            for words, key, text, url, where in PLACES:
                if words in fix["step"]:
                    row = grouped.setdefault(key, {"text": text, "why": WHY.get(key) or one_line(fix["why"], 200), "where": where, "url": url, "who": []})
                    if who not in row["who"]:
                        row["who"].append(who)
                    break
            else:
                rest += 1
    for row in grouped.values():
        names = row["who"]
        who = names[0] if len(names) == 1 else ", ".join(names[:-1]) + f" and {names[-1]}"
        steps.append({"do": row["text"].replace("{who}", who), "why": row["why"], "where": row["where"], "url": row["url"]})
    people = (case.get("notify") or {}).get("people") or []
    if people and sure:
        steps.append({"do": f"Warn the {len(people)} people who got the attacker's emails" if len(people) > 1 else "Warn the person who got the attacker's email",
                      "why": "They may act on a message that looks like it came from you.", "where": "The list is in this report under Warn. To draft the letters, run: case-zero letters", "url": ""})
    if rest:
        steps.append({"do": f"Give your IT person the {rest} technical step{'s' if rest > 1 else ''} further down", "why": "They close the way in, for everyone.",
                      "where": "In this report, under each account: Do this now", "url": ""})
    steps.append({"do": "Export fresh logs tomorrow and run this check again", "why": "It proves each step worked and that the attacker has not come back.",
                  "where": "Your IT person can run: case-zero verify", "url": ""})
    return steps


def text(case: dict[str, Any]) -> str:
    """The same words for a terminal, an email or a digest."""
    told = explain(case)
    lines = [told["headline"]] + ([told["detail"]] if told["detail"] else [])
    for person in told["people"]:
        if person["story"]:
            lines += ["", f"What happened to {person['who']}:" if person["sure"] else f"What we saw for {person['who']}:"]
            lines += [f"  - {s['text']}" for s in person["story"]]
    if told["more"]:
        lines.append(f"  (and {told['more']} more accounts in the report)")
    if told["steps"]:
        lines += ["", "Do this now:"] + [f"  {n}. {s['do']}.\n     {s['where']}." for n, s in enumerate(told["steps"], 1)]
    return "\n".join(lines)
