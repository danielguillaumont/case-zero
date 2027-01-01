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
from casezero.report import MARK

MAX_UPLOAD = 200 * 1024 * 1024
MAX_FORM = 64 * 1024
CASE_ID = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[a-z0-9_-]{1,40}$")
APP_CSP = ("default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; "
           "frame-src 'self'; frame-ancestors 'none'; base-uri 'none'")
REPORT_CSP = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; "
              "frame-ancestors 'self'; base-uri 'none'; form-action 'none'")
STEPS = {"contain": "Containment pack", "letters": "Draft letters", "bundle": "Custody bundle"}

STYLE = """
body{font:16px/1.5 "Archivo",system-ui,-apple-system,Segoe UI,sans-serif;margin:0;color:#0e0e0c;background:#f2eee4}
header{display:flex;align-items:center;gap:10px;background:#0e0e0c;color:#f2eee4;padding:14px 28px;border-bottom:3px solid #ffc81e}
header svg{width:26px;height:24px} header b{font:800 19px/1 "Archivo","Arial Narrow",sans-serif;font-stretch:82%;text-transform:uppercase}
main{max-width:1000px;margin:0 auto;padding:24px 28px}
.card{background:#fbf9f4;border:1px solid #d9d3c4;border-radius:0;padding:20px 24px;margin:0 0 18px}
h1{font:850 30px/1.05 "Archivo","Arial Narrow",sans-serif;font-stretch:75%;text-transform:uppercase;margin:0 0 8px}
h2{font:850 21px/1.1 "Archivo","Arial Narrow",sans-serif;font-stretch:78%;text-transform:uppercase;margin:0 0 10px}
input[type=text]{width:100%;box-sizing:border-box;padding:10px;border:2px solid #0e0e0c;border-radius:0;font:inherit;background:#fff}
button{background:#ffc81e;color:#0e0e0c;border:2px solid #0e0e0c;border-radius:0;padding:10px 16px;font:700 14px/1 inherit;text-transform:uppercase;letter-spacing:.03em;cursor:pointer}
button.ghost{background:transparent;color:#0e0e0c}
table{border-collapse:collapse;width:100%} td,th{text-align:left;padding:6px 8px;border-bottom:1px solid #d9d3c4}
.ok{color:#1f7a4d}.warn{color:#7f5700}.missing,.bad{color:#b81f18}.muted{color:#625e54;font-size:14px}
.verdict{font:850 24px/1.1 "Archivo","Arial Narrow",sans-serif;font-stretch:75%;text-transform:uppercase} a{color:#6b5000}
iframe{width:100%;height:70vh;border:2px solid #0e0e0c;border-radius:0;background:#fff}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
"""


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
                f'<body><header>{MARK}<b>Case Zero</b><span class="muted" style="color:#a8a294">{e(__version__)} · local, '
                f'offline</span></header><main>{body}</main></body></html>')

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
            rows.append(f'<tr><td><a href="{e(self.url("/case/" + folder.name))}">{e(meta.get("name", folder.name))}</a></td>'
                        f'<td>{e(meta.get("verdict_text", "?"))}</td><td class="muted">{e(meta.get("created", ""))}</td></tr>')
        past = (f'<div class="card"><h2>Earlier cases</h2><table>{"".join(rows)}</table></div>' if rows else "")
        note = f'<div class="card bad">{e(message)}</div>' if message else ""
        return self.page("Start", note + (
            '<div class="card"><h1>Was a mailbox compromised?</h1><p>Point Case Zero at the logs you exported from '
            'Microsoft 365, Google Workspace or Okta. Everything stays on this computer.</p>'
            + self.form("/check", '<label>Folder or ZIP on this computer<br><input type="text" name="path" '
                        'placeholder="C:\\Users\\you\\Downloads\\tenant-export.zip" required></label><p>'
                        '<button>Check the evidence</button></p>')
            + '<p class="muted">or upload a ZIP (up to 200 MB):</p>'
            + self.form("/upload", '<div class="row"><input type="file" name="evidence" accept=".zip" required>'
                        '<button class="ghost">Upload and check</button></div>', upload=True)
            + '</div><div class="card"><h2>Is this email real?</h2><p>Paste a suspicious email, or open the saved message '
              '(.eml). Nothing in it is opened or fetched.</p>'
            + self.form("/email", '<textarea name="text" rows="6" aria-label="The email" style="width:100%;box-sizing:border-box;'
                        'font:inherit;border:2px solid #0e0e0c;padding:10px"></textarea><p><input type="file" name="message" '
                        'accept=".eml" aria-label="Saved email"> <button>Check the email</button></p>', upload=True)
            + '</div>' + past))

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
        accounts = [a for a in case["accounts"] if a["verdict"] != "no_evidence"]
        rows = "".join(f'<tr><td>{e(a["user"])}</td><td>{e(a["verdict_text"])}</td></tr>' for a in accounts)
        actions = []
        for step, title in STEPS.items():
            built = (folder / "report" / {"contain": "contain", "letters": "letters", "bundle": "custody.json"}[step]).exists()
            link = (f' <a href="{e(self.url(f"/case/{case_id}/download/{step}.zip"))}">Download</a>' if built else "")
            actions.append(self.form(f"/case/{case_id}/{step}",
                                     f'<div class="row"><button class="ghost">{"Rebuild" if built else "Build"} '
                                     f'{e(title.lower())}</button>{link}</div>'))
        steps = "".join(f"<div>{a}</div>" for a in actions)
        from casezero.decisions import candidates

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
            '<div class="card"><h2>Is something here expected?</h2><p class="muted">Mark a finding as expected and '
            'Case Zero writes the narrowest rule that covers it, records who decided and why, and re-runs the triage. '
            'The finding stays visible in the report under Suppressed.</p>'
            + (f'<table>{"".join(decide_rows)}</table>' if decide_rows else '<p>No medium or high findings.</p>')
            + (f'<p class="muted">{len(decided)} finding(s) already marked expected.</p>' if decided else "")
            + '</div>')
        return self.page(meta.get("name", case_id), (
            f'<div class="card"><h1>{e(meta.get("name", case_id))}</h1><p class="verdict">{e(case["verdict_text"])}</p>'
            + (f"<table>{rows}</table>" if rows else "<p>No account shows medium or high severity activity.</p>")
            + '</div><div class="card"><h2>Next steps</h2><p class="muted">Nothing runs against the tenant. Scripts are '
              'dry runs until a person runs them with -Apply, and letters are drafts.</p>'
            + steps + f'<p><a href="{e(self.url(f"/case/{case_id}/download/report.zip"))}">Download the report and '
              f'exports</a> · <a href="{e(self.url(f"/case/{case_id}/report.html"))}" target="_blank" rel="noopener">'
              f'Open the report in its own tab</a> · <a href="{e(self.url("/"))}">All cases</a></p></div>'
            + decisions + f'<iframe title="Report" src="{e(self.url(f"/case/{case_id}/report.html"))}"></iframe>'))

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
