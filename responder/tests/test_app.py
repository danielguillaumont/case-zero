"""The local app: loopback only, token on every request, the whole flow end to end."""

from __future__ import annotations

import io
import threading
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from urllib.parse import urlencode

import pytest

from casezero.app import serve
from casezero.synth import generate

TOKEN = "test-token-123"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


@pytest.fixture()
def running(tmp_path: Path):
    server, app = serve(tmp_path / "cases", 0, TOKEN)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}", app, tmp_path
    server.shutdown()
    server.server_close()


def _open(url: str, data: bytes | None = None, headers: dict | None = None):
    opener = urllib.request.build_opener(NoRedirect)
    request = urllib.request.Request(url, data=data, headers=headers or {})
    try:
        response = opener.open(request, timeout=60)
        return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers), err.read()


def test_token_and_host_are_required(running) -> None:
    base, app, _ = running
    assert _open(base + "/")[0] == 403
    assert _open(base + "/?t=wrong")[0] == 403
    status, headers, body = _open(base + f"/?t={TOKEN}")
    assert status == 200 and b"Is somebody in our email?" in body
    assert "default-src 'none'" in headers["Content-Security-Policy"]
    # DNS rebinding: a page on another name that resolves to 127.0.0.1 is refused.
    assert _open(base + f"/?t={TOKEN}", headers={"Host": "evil.example"})[0] == 403
    # A cross-site form post without the token is refused.
    assert _open(base + "/check", urlencode({"path": "/"}).encode())[0] == 403
    assert _open(base + "/check", urlencode({"path": "/", "t": "nope"}).encode())[0] == 403


def test_check_triage_and_next_steps(running) -> None:
    base, app, tmp_path = running
    generate("aitm", 5, tmp_path / "gen", message_trace=True, snapshot=True)
    evidence = tmp_path / "gen" / "evidence"
    status, _, body = _open(base + "/check", urlencode({"path": str(evidence), "t": TOKEN}).encode())
    assert status == 200 and b"What the evidence covers" in body and b"Run the triage" in body
    status, headers, _ = _open(base + "/triage", urlencode({"path": str(evidence), "label": "Acme <b>", "t": TOKEN}).encode())
    assert status == 303
    location = headers["Location"]
    assert location.startswith("/case/") and f"t={TOKEN}" in location
    case_path = location.split("?")[0]
    status, _, page = _open(base + location)
    assert status == 200 and b"Compromised (confirmed)" in page and b"Acme &lt;b&gt;" in page
    status, headers, report = _open(base + f"{case_path}/report.html?t={TOKEN}")
    assert status == 200 and b"<html" in report and "script-src 'unsafe-inline'" in headers["Content-Security-Policy"]
    for step in ("contain", "letters", "bundle"):
        status, _, _ = _open(base + f"{case_path}/{step}", urlencode({"t": TOKEN}).encode())
        assert status == 303
        status, headers, blob = _open(base + f"{case_path}/download/{step}.zip?t={TOKEN}")
        assert status == 200 and headers["Content-Type"] == "application/zip"
        names = zipfile.ZipFile(io.BytesIO(blob)).namelist()
        assert names
        if step == "contain":
            assert any(n.endswith(".ps1") for n in names)
        if step == "letters":
            assert "letters/incident-summary.md" in names
    status, _, home = _open(base + f"/?t={TOKEN}")
    assert b"Earlier cases" in home


def test_upload_zip(running) -> None:
    base, app, tmp_path = running
    generate("clean", 2, tmp_path / "gen", message_trace=True)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for path in (tmp_path / "gen" / "evidence").rglob("*"):
            if path.is_file():
                archive.write(path, path.relative_to(tmp_path / "gen" / "evidence").as_posix())
    boundary = "----casezero"
    body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"t\"\r\n\r\n{TOKEN}\r\n"
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"evidence\"; filename=\"acme.zip\"\r\n"
            "Content-Type: application/zip\r\n\r\n").encode() + buffer.getvalue() + f"\r\n--{boundary}--\r\n".encode()
    status, _, page = _open(base + "/upload", body, {"Content-Type": f"multipart/form-data; boundary={boundary}"})
    assert status == 200 and b"What the evidence covers" in page
    status, _, page = _open(base + "/upload", body.replace(b"PK", b"XX", 1),
                            {"Content-Type": f"multipart/form-data; boundary={boundary}"})
    assert status == 400


def test_unknown_case_and_traversal_are_not_found(running) -> None:
    base, _, _ = running
    assert _open(base + f"/case/..%2F..%2Fetc/report.html?t={TOKEN}")[0] == 404
    assert _open(base + f"/case/20260101T000000Z-nope?t={TOKEN}")[0] == 404


def test_mark_expected_from_the_app(running) -> None:
    base, app, tmp_path = running
    generate("aitm", 2, tmp_path / "gen2")
    evidence = tmp_path / "gen2" / "evidence"
    _, headers, _ = _open(base + "/triage", urlencode({"path": str(evidence), "label": "Acme", "t": TOKEN}).encode())
    case_path = headers["Location"].split("?")[0]
    _, _, page = _open(base + headers["Location"])
    assert b"Mark expected" in page
    status, _, body = _open(base + f"{case_path}/decide",
                            urlencode({"finding": "999", "reason": "x", "by": "Dana", "t": TOKEN}).encode())
    assert status == 400 and b"no finding 999" in body
    status, _, _ = _open(base + f"{case_path}/decide",
                         urlencode({"finding": "1", "reason": "Office VPN", "by": "Dana", "t": TOKEN}).encode())
    assert status == 303
    _, _, page = _open(base + f"{case_path}?t={TOKEN}")
    assert b"already marked expected" in page


def test_email_check_in_the_app(running) -> None:
    base, _, _ = running
    boundary = "x42"
    body = (f'--{boundary}\r\nContent-Disposition: form-data; name="t"\r\n\r\n{TOKEN}\r\n--{boundary}\r\n'
            'Content-Disposition: form-data; name="text"\r\n\r\nPlease wire it to our new bank account today, I cannot talk. '
            f'<script>alert(1)</script>\r\n--{boundary}--\r\n').encode()
    status, _, page = _open(f"{base}/email?t={TOKEN}", body, {"Content-Type": f"multipart/form-data; boundary={boundary}"})
    assert status == 200 and b"Do not act on this email" in page and b"<script>alert" not in page


def test_a_first_time_user_can_see_an_example_and_what_to_ask_for(running) -> None:
    base, _, _ = running
    page = _open(f"{base}/?t={TOKEN}")[2]
    assert b"Show me an example" in page and b"Please don't delete anything yet" in page
    assert _open(f"{base}/demo", b"x=1")[0] == 403
    status, headers, _ = _open(f"{base}/demo", urlencode({"t": TOKEN}).encode())
    assert status == 303
    status, _, case = _open(base + headers["Location"])
    assert status == 200 and b"made-up break-in" in case


def test_bank_script_in_the_app(running) -> None:
    base, _, _ = running
    fields = {"t": TOKEN, "amount": "48200.00", "sent": "2026-11-12T14:30", "currency": "USD", "country": "us"}
    status, _, page = _open(f"{base}/recall", urlencode(fields).encode())
    assert status == 200 and b"48,200.00" in page
    for wrong in ({"amount": "<script>"}, {"sent": "soon"}):
        status, _, page = _open(f"{base}/recall", urlencode({**fields, **wrong}).encode())
        assert status == 400 and b"<script>" not in page
