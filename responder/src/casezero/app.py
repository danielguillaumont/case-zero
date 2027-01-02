"""A local app: the whole first hour in a browser, for people who don't use a terminal.

``case-zero app`` serves a small web app on 127.0.0.1 only. A random token,
made fresh on every start, is part of every URL and form, and requests with
another Host header are refused, so other sites in the browser and other
machines on the network can't drive it. Pages load nothing from outside
(strict Content Security Policy), and nothing is sent anywhere.

The flow is one screen per step: pick the evidence (a folder or ZIP path on
this machine, or an uploaded ZIP), check what it covers, triage, read the
report, then build and download the containment pack, the letters and the
custody bundle. Cases are kept in a folder (``case-zero-cases`` by default).
"""

from __future__ import annotations

import html
import io
import json
import re
import secrets
import shutil
import threading
import zipfile
from datetime import datetime, timezone
from email.parser import BytesParser
from email.policy import default as default_policy
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, urlsplit

from casezero import __version__
from casezero.brand import FONT, MARK, TOKENS

MAX_UPLOAD = 200 * 1024 * 1024
MAX_FORM = 64 * 1024
CASE_ID = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[a-z0-9_-]{1,40}$")
APP_CSP = ("default-src 'none'; style-src 'unsafe-inline'; font-src data:; img-src data:; form-action 'self'; "
           "frame-src 'self'; frame-ancestors 'none'; base-uri 'none'")
REPORT_CSP = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; font-src data:; img-src data:; "
              "frame-ancestors 'self'; base-uri 'none'; form-action 'none'")
STEPS = {"contain": "Containment pack", "letters": "Draft letters", "bundle": "Custody bundle"}
# What each one is for, in the words of someone who has never heard of it.
STEP_HELP = {"contain": "Scripts for your IT person that lock the intruder out. They only show what they would do until someone adds -Apply.",
             "letters": "Warnings to the people who got the intruder's emails, ready for you to read and send.",
             "bundle": "A sealed list of fingerprints, so a lawyer, insurer or the police can check that nothing was changed later."}

STYLE = FONT + TOKENS + """
*{box-sizing:border-box} body{font:400 16px/1.55 var(--sans);margin:0;color:var(--text);background:var(--bg);-webkit-font-smoothing:antialiased}
header{display:flex;align-items:center;gap:9px;background:#0b0d11;color:#eef1f5;padding:0 max(28px,calc(50vw - 560px));height:58px;--red:#ff4a63}
header svg{width:23px;height:23px} header a{display:flex;align-items:center;gap:9px;color:inherit;text-decoration:none} header b{font-weight:640;font-size:16.5px;letter-spacing:-.02em;color:inherit} header .muted{margin-left:auto;color:#98a1b0}
main{max-width:1176px;margin:0 auto;padding:36px 28px 80px}
b,strong{font-weight:600;color:var(--ink)} a{color:var(--ink);text-underline-offset:3px;text-decoration-thickness:1px} :focus-visible{outline:2px solid var(--focus);outline-offset:2px;border-radius:3px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:28px 32px;margin:0 0 20px}
h1,h2,h3{color:var(--ink);text-wrap:balance} h1{font-size:38px;font-weight:600;letter-spacing:-.038em;line-height:1.08;margin:0 0 12px} h2{font-size:21px;font-weight:600;letter-spacing:-.025em;line-height:1.25;margin:0 0 8px}
p{margin:0 0 14px;max-width:72ch} ul,ol{padding-left:22px} li{margin:0 0 8px} code{font-family:var(--mono);font-size:13px} pre{font:13px/1.6 var(--mono)}
label{font-weight:580;color:var(--ink);font-size:15px}
input[type=text],select,input[type=datetime-local],textarea{width:100%;min-height:45px;padding:10px 13px;border:1px solid var(--edge);border-radius:7px;font:400 16px/1.45 var(--sans);background:var(--card);color:var(--ink)} label input,label select{margin-top:6px} input::placeholder{color:var(--muted)}
button,.go{display:inline-block;background:var(--ink);color:var(--onink);border:1px solid var(--ink);border-radius:7px;padding:11px 19px;font:580 16px/1.35 var(--sans);text-decoration:none;cursor:pointer} button:hover,.go:hover{opacity:.86}
button.ghost{background:transparent;color:var(--ink);border-color:var(--edge)} button.ghost:hover{opacity:1;border-color:var(--ink)}
input[type=file]{font:inherit;font-size:15px;color:var(--muted);max-width:100%} input[type=file]::file-selector-button{font:580 15px/1.35 var(--sans);color:var(--ink);background:transparent;border:1px solid var(--edge);border-radius:7px;padding:9px 14px;margin-right:12px;cursor:pointer}
table{border-collapse:collapse;width:100%} td,th{text-align:left;padding:11px 14px 11px 0;border-top:1px solid var(--line);vertical-align:top} tr:first-child td{border-top:0} td input[type=text]{margin-bottom:6px}
.ok{color:var(--green)}.warn{color:var(--yellow)}.missing,.bad{color:var(--red)}.muted{color:var(--muted);font-size:14.5px}
.card.bad{border-color:var(--red)} .verdict{font-size:36px;font-weight:600;letter-spacing:-.038em;line-height:1.1;text-wrap:balance}
iframe{display:block;margin:0 0 20px;width:100%;height:82vh;border:1px solid var(--line);border-radius:12px;background:var(--card)}
summary{cursor:pointer;font-weight:580;color:var(--ink);margin-top:18px} details.card summary{margin:0} blockquote{margin:14px 0;padding:16px 18px;border-radius:9px;background:var(--bg);color:var(--ink)}
.row{display:flex;gap:12px;flex-wrap:wrap;align-items:end} .row label{flex:1 1 180px}
.split{display:grid;grid-template-columns:minmax(0,1.7fr) minmax(0,1fr);gap:20px;align-items:start} .pair{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:20px} .three{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:28px} .three p{margin:12px 0 0}
.or{border-top:1px solid var(--line);margin:22px 0 0;padding-top:18px} .fields{display:grid;grid-template-columns:1fr 1fr;gap:14px} .fields label{display:block} .fields button{justify-self:start}
.night{background:#0b0d11;border-color:#0b0d11;color:#98a1b0;--ink:#eef1f5;--onink:#0c0e13;--red:#ff4a63} .night svg{display:block;width:100%;height:84px;margin:0 0 20px} .night path{fill:none;stroke:#5b6474;stroke-width:1.25;vector-effect:non-scaling-stroke} .night .x{stroke:var(--red);stroke-width:2}
.past{list-style:none;margin:0;padding:0;font-size:15px} .past li{padding:11px 0;margin:0;border-top:1px solid var(--line)} .past li:first-child{border:0;padding-top:4px} .past a{font-weight:580}
.links{display:flex;flex-wrap:wrap;gap:12px 22px;align-items:center;margin:0}
.told{list-style:none;padding:0;margin:0 0 22px} .told li{padding:10px 0;margin:0;border-top:1px solid var(--line);color:var(--ink);font-size:17px}
@media (max-width:860px){.split,.pair,.three{grid-template-columns:minmax(0,1fr)} main{padding:22px 16px 60px} .card{padding:22px 20px} h1,.verdict{font-size:29px} header{padding:0 16px}} @media (max-width:520px){.fields{grid-template-columns:minmax(0,1fr)}}
"""

# A few ordinary days and one visit that wasn't. Decoration for the example, so it is drawn by hand and not from a case.
EXAMPLE = ('<svg viewBox="0 0 100 30" preserveAspectRatio="none" aria-hidden="true"><path d="'
           + "".join(f"M{day * 20 + 6 + n * 1.3 + (n * 7 + lane * 5 + day * 3) % 5 * .3:.1f} {lane * 7.5 + 1 + (n + lane) % 3 * .8:.1f}v{5.5 - (n + lane) % 3 * 1.6:.1f}"
                     for day in range(5) for lane in range(4) for n in range(8) if (n * 3 + lane + day) % 4)
           + '"/><path class="x" d="M60.6 15.5v6M61.4 15.5v6M62 15.5v6M63.2 15.5v6"/></svg>')


# Shown where a first-time user gets stuck: they have a worry, not a log export.
GET_RECORDS = (
    "<details><summary>I don't have the records yet</summary><p>Ask whoever looks after your email (your IT person or provider) to send you these. "
    "You can copy and paste this:</p><blockquote>We think someone may have got into one of our mailboxes. Please export the last 30 days, or "
    "longer if you can, of: the Microsoft Entra sign-in logs, the Entra audit logs, and the Microsoft Purview audit log for everyone. Put them in "
    "one ZIP. Please don't delete anything yet.</blockquote><p>If you are the admin, this fetches them, read-only:</p>"
    "<p><code>case-zero collect --tenant yourcompany.onmicrosoft.com --days 30 --triage</code></p></details>")


def e(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


class App:
    def __init__(self, cases: Path, token: str | None = None):
        self.cases = cases.resolve()
        self.cases.mkdir(parents=True, exist_ok=True)
        self.token = token or secrets.token_urlsafe(24)
        self.lock = threading.Lock()

    # ------------------------------------------------------------------ pages

    def page(self, title: str, body: str) -> str:
        return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{e(title)} - Case Zero</title>'
                f'<meta name="viewport" content="width=device-width,initial-scale=1"><style>{STYLE}</style></head>'
                f'<body><header><a href="{e(self.url("/"))}">{MARK}<b>Case Zero</b></a><span class="muted">Version {e(__version__)}, '
                f'running only on this computer</span></header><main>{body}</main></body></html>')

    def url(self, path: str) -> str:
        return f"{path}?t={quote(self.token)}"

    def form(self, action: str, inner: str, upload: bool = False) -> str:
        kind = ' enctype="multipart/form-data"' if upload else ""
        return (f'<form method="post" action="{e(action)}"{kind}><input type="hidden" name="t" value="{e(self.token)}">'
                f'{inner}</form>')

    def home(self, message: str = "") -> str:
        cases = sorted((p for p in self.cases.iterdir() if p.is_dir() and CASE_ID.match(p.name)), reverse=True)[:30]
        rows = []
        for folder in cases:
            meta = self._meta(folder)
            tone = {"confirmed": "bad", "likely": "bad", "possible": "warn", "no_evidence": "ok"}.get(meta.get("verdict", ""), "muted")
            rows.append(f'<li><a href="{e(self.url("/case/" + folder.name))}">{e(meta.get("name", folder.name))}</a>'
                        f'<br><span class="{tone}">{e(meta.get("verdict_text", "?"))}</span> <span class="muted">{e(meta.get("created", ""))}</span></li>')
        past = (f'<div class="card"><h2>Earlier cases</h2><ul class="past">{"".join(rows)}</ul></div>' if rows else "")
        note = f'<div class="card bad">{e(message)}</div>' if message else ""
        money = "".join(f"<option>{c}</option>" for c in ("USD", "CAD", "GBP", "EUR", "AUD"))
        return self.page("Start", note + (
            '<div class="split"><div class="card"><h1>Is somebody in our email?</h1><p>Point Case Zero at the logs you exported from '
            'Microsoft 365, Google Workspace or Okta. Everything stays on this computer.</p>'
            + self.form("/check", '<label>Folder or ZIP on this computer<br><input type="text" name="path" '
                        'placeholder="C:\\Users\\you\\Downloads\\tenant-export.zip" required></label><p></p>'
                        '<button>Check the evidence</button>')
            + '<div class="or"><p class="muted">Or upload a ZIP, up to 200 MB.</p>'
            + self.form("/upload", '<div class="row"><input type="file" name="evidence" accept=".zip" aria-label="ZIP of exports" required>'
                        '<button class="ghost">Upload and check</button></div>', upload=True)
            + '</div>' + GET_RECORDS + '</div><div><div class="card night">' + EXAMPLE
            + '<h2>First time here?</h2><p>Watch it solve a made-up break-in at a small dental office. It takes a few seconds.</p>'
            + self.form("/demo", '<button>Show me an example</button>')
            + '</div>' + past + '</div></div><div class="pair"><div class="card"><h2>Is this email real?</h2><p>Paste a suspicious email, or open the '
              'saved message (.eml). Nothing in it is opened or fetched.</p>'
            + self.form("/email", '<textarea name="text" rows="6" aria-label="The email"></textarea><p></p><p><input type="file" name="message" '
                        'accept=".eml" aria-label="Saved email"></p><button>Check the email</button>', upload=True)
            + '</div><div class="card"><h2>Already paid? Move fast.</h2><p>Write down what to tell your bank. Don\'t type account numbers.</p>'
            + self.form("/recall", '<div class="fields"><label>How much <input type="text" name="amount" placeholder="48200.00" required></label>'
                        f'<label>Currency <select name="currency">{money}</select></label>'
                        '<label>When it was sent <input type="datetime-local" name="sent" required></label>'
                        '<label>Where you are <select name="country"><option value="us">United States</option><option value="ca">Canada</option>'
                        '<option value="uk">United Kingdom</option><option value="au">Australia</option><option value="other">Somewhere else</option></select></label>'
                        '<button>Write my script</button></div>')
            + '</div></div>'))

    def demo(self) -> str:
        """A made-up incident, triaged like any other. Its evidence stays in the cases folder, so it can be looked at."""
        from casezero.synth import generate

        folder = self.cases / "examples" / secrets.token_hex(4)
        generate("aitm", 7, folder, message_trace=True, snapshot=True, web=True, posture=True)
        return self.triage(folder / "evidence", "Example: a made-up break-in")

    def recall(self, form: dict[str, list[str]]) -> str:
        from casezero import recall

        given = {key: (form.get(key) or [""])[0].strip() for key in ("amount", "sent", "currency", "country")}
        # The browser and this program are on the same computer, so its time zone is the right one.
        offset = datetime.fromisoformat(given["sent"]).astimezone().strftime("%z")
        paid = recall.payment(given["amount"], given["sent"], given["currency"], f"{offset[:3]}:{offset[3:5]}")
        pack = recall.build(paid, datetime.now(timezone.utc), given["country"])
        steps = "".join(f"<li>{e(s)}</li>" for s in pack["script"])
        return self.page("What to tell the bank", (
            f'<div class="card"><p class="verdict bad">{e(pack["clock"]["text"])}</p><ol>{steps}</ol>'
            f'<h2>The same request in writing</h2><pre style="white-space:pre-wrap">{e(pack["request"])}</pre>'
            f'<p><a href="{e(self.url("/"))}">Back</a></p></div>'))

    def email(self, data: bytes) -> str:
        from casezero.mailcheck import check

        result = check(data)
        tone = {"danger": "bad", "caution": "warn"}.get(result["verdict"], "")  # never green: no finding is not "safe"
        why = "".join(f"<li><b>{e(r['title'])}.</b> {e(r['why'])}</li>" for r in result["reasons"])
        todo = "".join(f"<li>{e(s)}</li>" for s in result["do"])
        limits = "".join(f"<li>{e(s)}</li>" for s in result["limits"])
        return self.page(result["headline"], (
            f'<div class="card"><p class="verdict {tone}">{e(result["headline"])}</p><p>{e(result["summary"])}</p>'
            + (f"<h2>Why</h2><ul>{why}</ul>" if why else "") + f"<h2>What to do</h2><ol>{todo}</ol>"
            + (f'<p class="muted">What this check can\'t see</p><ul class="muted">{limits}</ul>' if limits else "")
            + f'<p><a href="{e(self.url("/"))}">Back</a></p></div>'))

    def check(self, path: Path, name: str) -> str:
        from casezero.coverage import measure
        from casezero.detections import unrunnable
        from casezero.evidence import open_evidence
        from casezero.ingest import ingest

        with open_evidence(path) as root:
            result = ingest(root)
        summary = result.summary()
        cov = measure(result.events, unrunnable(result.events))
        rows = "".join(f'<tr><td class="{e(c["status"])}">{e(c["status"])}</td><td>{e(c["check"])}</td>'
                       f'<td>{e(c["detail"])}</td></tr>' for c in cov["checks"])
        ready = summary["events"] > 0
        go = self.form("/triage", f'<input type="hidden" name="path" value="{e(path)}">'
                                  f'<input type="hidden" name="name" value="{e(name)}">'
                                  '<label>Name for this case<br><input type="text" name="label" '
                                  f'value="{e(name)}"></label><p><button>Run the triage</button></p>') if ready else (
            '<p class="bad">No log records were recognised. Check that the folder holds the exports.</p>')
        return self.page("Check", (
            f'<div class="card"><h1>What the evidence covers</h1><p>{summary["events"]:,} records from '
            f'{len(result.files)} file(s), {e(summary["first_event"] or "?")} to {e(summary["last_event"] or "?")}. '
            f'Platforms: {e(", ".join(summary["platforms"]))}.</p><table>{rows}</table></div>'
            f'<div class="card">{go}<p class="muted"><a href="{e(self.url("/"))}">Start again</a></p></div>'))

    def triage(self, path: Path, label: str) -> str:
        from casezero import exports
        from casezero.report import render
        from casezero.triage import TriageInput, run

        case = run(TriageInput(evidence=path))
        slug = re.sub(r"[^a-z0-9_-]+", "-", label.lower()).strip("-")[:40] or "case"
        case_id = f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{slug}"
        with self.lock:
            folder = self.cases / case_id
            n = 1
            while folder.exists():
                n += 1
                folder = self.cases / f"{case_id[:-len(slug)]}{slug[:36]}-{n}"
            report = folder / "report"
            report.mkdir(parents=True)
        (report / "case.json").write_text(json.dumps(case, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        (report / "report.html").write_text(render(case), encoding="utf-8")
        exports.write_all(case, report)
        meta = {"name": label[:120], "evidence": str(path), "verdict": case["verdict"], "verdict_text": case["verdict_text"],
                "created": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")}
        (folder / "case-zero-app.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
        return folder.name

    def _meta(self, folder: Path) -> dict[str, Any]:
        try:
            return json.loads((folder / "case-zero-app.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    def case_page(self, case_id: str) -> str:
        folder = self.cases / case_id
        case = json.loads((folder / "report" / "case.json").read_text(encoding="utf-8"))
        meta = self._meta(folder)
        actions = []
        for step, title in STEPS.items():
            built = (folder / "report" / {"contain": "contain", "letters": "letters", "bundle": "custody.json"}[step]).exists()
            link = (f' <a href="{e(self.url(f"/case/{case_id}/download/{step}.zip"))}">Download</a>' if built else "")
            actions.append(self.form(f"/case/{case_id}/{step}",
                                     f'<div class="row"><button class="ghost">{"Rebuild" if built else "Build"} '
                                     f'{e(title.lower())}</button>{link}</div><p class="muted">{e(STEP_HELP[step])}</p>'))
        steps = "".join(f"<div>{a}</div>" for a in actions)
        from casezero.decisions import candidates
        from casezero.plain import explain

        decide_rows = []
        for number, f in enumerate(candidates(case), 1):
            decide_rows.append(
                f'<tr><td>{e(f["severity"])}</td><td>{e(f["user"])}</td><td>{e(f["title"])}<br>'
                f'<span class="muted">{e(f["timestamp"])}</span></td><td>'
                + self.form(f"/case/{case_id}/decide",
                            f'<input type="hidden" name="finding" value="{number}">'
                            '<input type="text" name="reason" placeholder="Why it is expected" required>'
                            '<input type="text" name="by" placeholder="Your name" required>'
                            + ('<label class="muted"><input type="checkbox" name="force" value="1"> it is a high-severity '
                               'action inside the account, and I am sure</label>' if f["severity"] == "high" else "")
                            + '<button class="ghost">Mark expected</button>') + '</td></tr>')
        decided = case.get("suppressed") or []
        decisions = (
            '<details class="card"><summary>Was some of this normal?</summary><p class="muted">Mark a finding as expected and '
            'Case Zero writes the narrowest rule that covers it, records who decided and why, and re-runs the triage. '
            'The finding stays visible in the report under Suppressed.</p>'
            + (f'<table>{"".join(decide_rows)}</table>' if decide_rows else '<p>No medium or high findings.</p>')
            + (f'<p class="muted">{len(decided)} finding(s) already marked expected.</p>' if decided else "")
            + '</details>')
        told = explain(case)
        story = "".join(f'<h2>{e(person["who"])}</h2><ul class="told">{"".join(f"<li>{e(line['text'])}</li>" for line in person["story"])}</ul>'
                        for person in told["people"])
        report = e(self.url(f"/case/{case_id}/report.html"))
        return self.page(meta.get("name", case_id), (
            f'<div class="card"><p class="muted">{e(meta.get("name", case_id))} · {e(case["verdict_text"])}</p><h1>{e(told["headline"])}</h1>'
            + (f'<p>{e(told["detail"])}</p>' if told["detail"] else "") + story
            + f'<p class="links"><a class="go" href="{report}" target="_blank" rel="noopener">Open the full report</a> '
              f'<a href="{e(self.url(f"/case/{case_id}/download/report.zip"))}">Download everything</a> '
              f'<a href="{e(self.url("/"))}">All cases</a></p></div>'
            + f'<iframe title="Report" src="{report}"></iframe>'
            + f'<div class="card"><h2>Get help with the next steps</h2><p class="muted">Case Zero changes nothing and sends nothing. A person does.</p><div class="three">{steps}</div></div>'
            + decisions))

    def decide(self, case_id: str, number: int, reason: str, by: str, force: bool) -> None:
        from casezero import exports
        from casezero.decisions import combined_allowlist, decide
        from casezero.report import render
        from casezero.triage import TriageInput, run

        folder = self.cases / case_id
        report = folder / "report"
        decide(report, number, reason, by, None, force)
        meta = self._meta(folder)
        case = run(TriageInput(evidence=Path(meta["evidence"]), allowlist=combined_allowlist(report, None)))
        (report / "case.json").write_text(json.dumps(case, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        (report / "report.html").write_text(render(case), encoding="utf-8")
        exports.write_all(case, report)
        meta.update(verdict=case["verdict"], verdict_text=case["verdict_text"])
        (folder / "case-zero-app.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")

    def build(self, case_id: str, step: str) -> None:
        folder = self.cases / case_id / "report"
        case = json.loads((folder / "case.json").read_text(encoding="utf-8"))
        if step == "contain":
            from casezero.contain import write_pack

            target = folder / "contain"
            if target.exists():
                shutil.rmtree(target)
            write_pack(case, target)
        elif step == "letters":
            from casezero.letters import write_letters

            target = folder / "letters"
            if target.exists():
                shutil.rmtree(target)
            write_letters(case, target)
        else:
            from casezero.custody import build

            meta = self._meta(self.cases / case_id)
            evidence = Path(meta["evidence"]) if meta.get("evidence") else None
            build(folder, evidence if evidence and evidence.exists() else None, None)

    def download(self, case_id: str, what: str) -> bytes:
        folder = self.cases / case_id / "report"
        parts = {"report": [p for p in folder.iterdir() if p.is_file()],
                 "contain": sorted((folder / "contain").rglob("*")),
                 "letters": sorted((folder / "letters").rglob("*")),
                 "bundle": [folder / "custody.json", *(p for p in (folder / "custody.json.sig", folder / "allowed_signers")
                                                       if p.exists())]}[what]
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            for path in parts:
                if path.is_file() and not path.is_symlink():
                    archive.write(path, path.relative_to(folder).as_posix())
        return buffer.getvalue()


class Handler(BaseHTTPRequestHandler):
    app: App
    server_version = "case-zero"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - quiet by default
        return

    # -------------------------------------------------------------- plumbing

    def _send(self, status: int, body: bytes, kind: str = "text/html; charset=utf-8", csp: str = APP_CSP,
              extra: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", csp)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _html(self, text: str, status: int = 200) -> None:
        self._send(status, text.encode("utf-8"))

    def _redirect(self, path: str) -> None:
        self._send(HTTPStatus.SEE_OTHER, b"", extra={"Location": self.app.url(path)})

    def _host_ok(self) -> bool:
        port = self.server.server_address[1]
        return self.headers.get("Host", "") in (f"127.0.0.1:{port}", f"localhost:{port}")

    def _token(self, query: dict[str, list[str]], form: dict[str, list[str]] | None = None) -> bool:
        given = (form or {}).get("t", [""])[0] or query.get("t", [""])[0]
        return secrets.compare_digest(given.encode(), self.app.token.encode())

    def _refuse(self) -> None:
        self._send(HTTPStatus.FORBIDDEN, b"Forbidden: open the link Case Zero printed when it started.",
                   kind="text/plain; charset=utf-8")

    def _case_id(self, value: str) -> str | None:
        return value if CASE_ID.match(value) and (self.app.cases / value / "report" / "case.json").is_file() else None

    # ---------------------------------------------------------------- routes

    def do_GET(self) -> None:  # noqa: N802
        split = urlsplit(self.path)
        query = parse_qs(split.query)
        if not self._host_ok() or not self._token(query):
            return self._refuse()
        parts = [p for p in split.path.split("/") if p]
        try:
            if not parts:
                return self._html(self.app.home())
            if parts[0] == "case" and len(parts) >= 2 and (case_id := self._case_id(parts[1])):
                if len(parts) == 2:
                    return self._html(self.app.case_page(case_id))
                if parts[2:] == ["report.html"]:
                    body = (self.app.cases / case_id / "report" / "report.html").read_bytes()
                    return self._send(200, body, csp=REPORT_CSP, extra={"X-Frame-Options": "SAMEORIGIN"})
                if len(parts) == 4 and parts[2] == "download" and parts[3].removesuffix(".zip") in ("report", *STEPS):
                    what = parts[3].removesuffix(".zip")
                    body = self.app.download(case_id, what)
                    return self._send(200, body, kind="application/zip", extra={
                        "Content-Disposition": f'attachment; filename="{case_id}-{what}.zip"'})
            return self._send(HTTPStatus.NOT_FOUND, b"Not found", kind="text/plain; charset=utf-8")
        except (OSError, KeyError, ValueError) as exc:
            return self._html(self.app.page("Error", f'<div class="card bad">{e(exc)}</div>'), 500)

    def do_POST(self) -> None:  # noqa: N802
        split = urlsplit(self.path)
        query = parse_qs(split.query)
        if not self._host_ok():
            return self._refuse()
        length = int(self.headers.get("Content-Length") or 0)
        kind = self.headers.get("Content-Type", "")
        limit = MAX_UPLOAD if kind.startswith("multipart/form-data") else MAX_FORM
        if length <= 0 or length > limit:
            return self._send(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, b"Too large", kind="text/plain; charset=utf-8")
        raw = self.rfile.read(length)
        upload: bytes | None = None
        letter: bytes | None = None
        upload_name = "upload"
        if kind.startswith("multipart/form-data"):
            message = BytesParser(policy=default_policy).parsebytes(
                b"Content-Type: " + kind.encode("latin-1") + b"\r\n\r\n" + raw)
            form: dict[str, list[str]] = {}
            for part in message.iter_parts():
                name = part.get_param("name", header="content-disposition")
                if name == "evidence":
                    upload = part.get_payload(decode=True)
                    upload_name = Path(part.get_filename() or "upload.zip").stem
                elif name == "message":
                    letter = part.get_payload(decode=True)
                elif name:
                    form.setdefault(name, []).append(part.get_content().strip())
        else:
            form = parse_qs(raw.decode("utf-8", "replace"))
        if not self._token(query, form):
            return self._refuse()
        parts = [p for p in split.path.split("/") if p]
        try:
            if parts == ["check"]:
                path = Path(form.get("path", [""])[0].strip().strip('"')).expanduser()
                if not path.exists():
                    return self._html(self.app.home(f"{path} doesn't exist on this computer."), 400)
                return self._html(self.app.check(path, path.stem or path.name))
            if parts == ["upload"]:
                if not upload or not upload.startswith(b"PK"):
                    return self._html(self.app.home("That doesn't look like a ZIP file."), 400)
                inbox = self.app.cases / "uploads"
                inbox.mkdir(exist_ok=True)
                target = inbox / f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')}.zip"
                target.write_bytes(upload)
                name = re.sub(r"[^A-Za-z0-9 _-]+", "", upload_name)[:40] or "upload"
                return self._html(self.app.check(target, name))
            if parts == ["email"]:
                data = letter or form.get("text", [""])[0].encode("utf-8")
                if not data.strip():
                    return self._html(self.app.home("Paste an email or choose a saved one first."), 400)
                try:
                    return self._html(self.app.email(data))
                except ValueError as exc:
                    return self._html(self.app.home(str(exc)), 400)
            if parts == ["demo"]:
                return self._redirect(f"/case/{self.app.demo()}")
            if parts == ["recall"]:
                try:
                    return self._html(self.app.recall(form))
                except ValueError as exc:
                    return self._html(self.app.home(str(exc)), 400)
            if parts == ["triage"]:
                path = Path(form.get("path", [""])[0])
                label = (form.get("label", [""])[0] or form.get("name", [""])[0] or path.stem).strip()[:120]
                case_id = self.app.triage(path, label)
                return self._redirect(f"/case/{case_id}")
            if len(parts) == 3 and parts[0] == "case" and parts[2] == "decide" and (case_id := self._case_id(parts[1])):
                try:
                    self.app.decide(case_id, int(form.get("finding", ["0"])[0]), form.get("reason", [""])[0],
                                    form.get("by", [""])[0], form.get("force", [""])[0] == "1")
                except ValueError as exc:
                    return self._html(self.app.page("Not recorded", f'<div class="card bad">{e(exc)}</div><p><a href='
                                                    f'"{e(self.app.url("/case/" + case_id))}">Back to the case</a></p>'), 400)
                return self._redirect(f"/case/{case_id}")
            if len(parts) == 3 and parts[0] == "case" and parts[2] in STEPS and (case_id := self._case_id(parts[1])):
                self.app.build(case_id, parts[2])
                return self._redirect(f"/case/{case_id}")
            return self._send(HTTPStatus.NOT_FOUND, b"Not found", kind="text/plain; charset=utf-8")
        except Exception as exc:  # noqa: BLE001 - show the error on the page instead of dropping the connection
            return self._html(self.app.page("Error", f'<div class="card bad">{e(type(exc).__name__)}: {e(exc)}</div>'
                                                     f'<p><a href="{e(self.app.url("/"))}">Start again</a></p>'), 500)


def serve(cases: Path, port: int = 0, token: str | None = None) -> tuple[ThreadingHTTPServer, App]:
    app = App(cases, token)
    handler = type("BoundHandler", (Handler,), {"app": app})
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    return server, app
