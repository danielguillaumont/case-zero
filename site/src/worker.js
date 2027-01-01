// Runs Case Zero inside the visitor's browser. Evidence is written to Pyodide's in-memory file system and the
// command line tool itself does the work, so the result is the same case, fingerprint included, as on a laptop.
// The page's Content-Security-Policy allows no outside connections, so nothing read here can leave.
import { loadPyodide } from "./pyodide/pyodide.mjs";

let ready = null;

async function boot() {
  const py = await loadPyodide({ indexURL: new URL("./pyodide/", import.meta.url).href });
  const bundle = await (await fetch(new URL("./casezero.json", import.meta.url))).json();
  for (const [path, text] of Object.entries(bundle.files)) {
    const full = "/lib/cz/" + path;
    py.FS.mkdirTree(full.slice(0, full.lastIndexOf("/")));
    py.FS.writeFile(full, text);
  }
  py.runPython(`
import sys
sys.path.insert(0, "/lib/cz")
import io, json, contextlib, shutil
from pathlib import Path
from casezero.cli import main

def case_zero(argv, out):
    shutil.rmtree(out, ignore_errors=True)
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer), contextlib.redirect_stderr(buffer):
        try:
            code = main(argv)
        except SystemExit as stop:
            code = stop.code if isinstance(stop.code, int) else 2
    report = Path(out) / "report.html"
    case = Path(out) / "case.json"
    return json.dumps({"code": code, "log": buffer.getvalue()[-4000:],
                       "report": report.read_text(encoding="utf-8") if report.exists() else None,
                       "case": case.read_text(encoding="utf-8") if case.exists() else None})
`);
  py.runPython(`
def check_email(raw, known):
    from casezero.mailcheck import check
    try:
        return json.dumps(check(bytes(raw), tuple(known)))
    except ValueError as exc:
        return json.dumps({"error": str(exc)})

def recall_pack(fields):
    from datetime import datetime, timezone
    from casezero import recall
    f = json.loads(fields)
    try:
        paid = recall.payment(f["amount"], f["sent"], f["currency"], f["zone"], payer_bank=f["bank"], payee=f["payee"])
        return json.dumps(recall.build(paid, datetime.now(timezone.utc), f["country"]))
    except ValueError as exc:
        return json.dumps({"error": str(exc)})
`);
  return { py, version: bundle.version };
}

function clean(path) {
  // Keep a relative path inside /work/evidence: no absolute paths, no "..", no empty parts.
  const parts = String(path).replaceAll("\\", "/").split("/").filter((p) => p && p !== "." && p !== "..");
  return parts.join("/").slice(0, 400) || "file";
}

self.onmessage = async (event) => {
  // Only the lab page that started this worker can message it. Browsers give its messages an empty
  // origin or the page's own; refuse anything else, and anything that isn't one of the lab's requests.
  if (event.origin && event.origin !== self.location.origin) return;
  const data = event.data;
  if (!data || !["boot", "demo", "triage", "email", "recall"].includes(data.type)) return;
  try {
    ready ??= boot();
    const { py, version } = await ready;
    if (data.type === "boot") return self.postMessage({ type: "ready", version });
    if (data.type === "email") return self.postMessage({ type: "email", result: JSON.parse(py.globals.get("check_email")(new Uint8Array(data.bytes), [])) });
    if (data.type === "recall") return self.postMessage({ type: "recall", result: JSON.parse(py.globals.get("recall_pack")(JSON.stringify(data.fields))) });
    const started = performance.now();
    let argv, out;
    if (data.type === "demo") {
      out = "/work/demo/report";
      argv = ["demo", "--scenario", data.scenario, "--seed", String(data.seed ?? 7), "--out", "/work/demo"];
      py.runPython('import shutil; shutil.rmtree("/work/demo", ignore_errors=True)');
    } else {
      py.runPython('import shutil; shutil.rmtree("/work/evidence", ignore_errors=True)');
      let target = "/work/evidence";
      for (const file of data.files) {
        const path = "/work/evidence/" + clean(file.path);
        py.FS.mkdirTree(path.slice(0, path.lastIndexOf("/")));
        py.FS.writeFile(path, new Uint8Array(file.bytes));
      }
      if (data.files.length === 1 && /\.zip$/i.test(data.files[0].path)) target = "/work/evidence/" + clean(data.files[0].path);
      out = "/work/out";
      argv = ["triage", target, "--out", out];
    }
    const result = JSON.parse(py.globals.get("case_zero")(argv, out));
    self.postMessage({ type: "result", ...result, seconds: (performance.now() - started) / 1000 });
  } catch (error) {
    self.postMessage({ type: "error", message: String(error && error.message || error).slice(-2000) });
  }
};
