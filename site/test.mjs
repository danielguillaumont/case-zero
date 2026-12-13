// Proves the browser build gives the same answer as the command line. Triage one evidence file inside Pyodide,
// from the built bundle, and compare the case fingerprint with the one the CLI wrote for the same file.
// Usage: node test.mjs EVIDENCE.zip EXPECTED_CASE_SHA256
import { loadPyodide } from "pyodide";
import { readFileSync } from "node:fs";

const [evidence, expected] = process.argv.slice(2);
if (!evidence || !expected) {
  console.error("usage: node test.mjs EVIDENCE.zip EXPECTED_CASE_SHA256");
  process.exit(2);
}
const py = await loadPyodide();
const bundle = JSON.parse(readFileSync(new URL("./dist/casezero.json", import.meta.url)));
for (const [path, text] of Object.entries(bundle.files)) {
  const full = "/lib/cz/" + path;
  py.FS.mkdirTree(full.slice(0, full.lastIndexOf("/")));
  py.FS.writeFile(full, text);
}
py.FS.mkdirTree("/work");
py.FS.writeFile("/work/evidence.zip", new Uint8Array(readFileSync(evidence)));
const got = py.runPython(`
import sys, io, json, contextlib
sys.path.insert(0, "/lib/cz")
from casezero.cli import main
with contextlib.redirect_stdout(io.StringIO()):
    main(["triage", "/work/evidence.zip", "--out", "/work/out"])
json.load(open("/work/out/case.json", encoding="utf-8"))["case_sha256"]
`);
console.log(`Case Zero ${bundle.version} in the browser build: ${got}`);
if (got !== expected) {
  console.error(`MISMATCH: the command line wrote ${expected} for the same evidence`);
  process.exit(1);
}
console.log("Same case as the command line.");
