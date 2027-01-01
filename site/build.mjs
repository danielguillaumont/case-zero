// Builds the static site into dist/: the pages, the Pyodide runtime copied from the pinned npm package (so the
// site never loads code from a third-party CDN), and Case Zero's own Python source as one JSON bundle.
import { createHash } from "node:crypto";
import { cpSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { loadPyodide } from "pyodide";

const here = dirname(fileURLToPath(import.meta.url));
const dist = join(here, "dist");
const source = join(here, "..", "responder", "src", "casezero");
const runtime = join(here, "node_modules", "pyodide");
const RUNTIME_FILES = ["pyodide.mjs", "pyodide.asm.mjs", "pyodide.asm.wasm", "python_stdlib.zip", "pyodide-lock.json"];

rmSync(dist, { recursive: true, force: true });
mkdirSync(join(dist, "pyodide"), { recursive: true });
cpSync(join(here, "src"), dist, { recursive: true });
for (const name of RUNTIME_FILES) cpSync(join(runtime, name), join(dist, "pyodide", name));

// Brand fonts, self-hosted like everything else (SIL Open Font License, copied alongside).
const FONTS = {
  "archivo.woff2": "@fontsource-variable/archivo/files/archivo-latin-wdth-normal.woff2",
  "plex-mono-400.woff2": "@fontsource/ibm-plex-mono/files/ibm-plex-mono-latin-400-normal.woff2",
  "plex-mono-600.woff2": "@fontsource/ibm-plex-mono/files/ibm-plex-mono-latin-600-normal.woff2",
  "LICENSE-archivo.txt": "@fontsource-variable/archivo/LICENSE",
  "LICENSE-plex-mono.txt": "@fontsource/ibm-plex-mono/LICENSE",
};
mkdirSync(join(dist, "fonts"), { recursive: true });
for (const [name, from] of Object.entries(FONTS)) cpSync(join(here, "node_modules", from), join(dist, "fonts", name));

function walk(folder) {
  return readdirSync(folder).flatMap((name) => {
    const path = join(folder, name);
    if (name === "__pycache__") return [];
    return statSync(path).isDirectory() ? walk(path) : [path];
  });
}
const files = {};
for (const path of walk(source).sort()) {
  if (!/\.(py|json|toml|txt|md)$/.test(path)) continue;
  files["casezero/" + relative(source, path).split("\\").join("/")] = readFileSync(path, "utf8");
}
const version = /__version__ = "([^"]+)"/.exec(files["casezero/__init__.py"])[1];
const bundle = JSON.stringify({ version, files });
writeFileSync(join(dist, "casezero.json"), bundle);
const pyodideVersion = JSON.parse(readFileSync(join(runtime, "package.json"), "utf8")).version;
const integrity = {
  casezero: version,
  pyodide: pyodideVersion,
  bundle_sha256: createHash("sha256").update(bundle).digest("hex"),
  files: Object.keys(files).length,
};
writeFileSync(join(dist, "build.json"), JSON.stringify(integrity, null, 2) + "\n");
// What the landing page shows before it loads the engine, made by the engine itself, here and now.
const py = await loadPyodide();
for (const [path, text] of Object.entries(files)) {
  const full = "/lib/cz/" + path;
  py.FS.mkdirTree(full.slice(0, full.lastIndexOf("/")));
  py.FS.writeFile(full, text);
}
const made = JSON.parse(py.runPython(`
import sys, json
sys.path.insert(0, "/lib/cz")
from casezero import showcase
from casezero.synth.tenant import SCENARIOS
json.dumps({"demo": showcase.demo(), "emails": showcase.emails(), "cases": showcase.cases(),
            "scenarios": len([s for s in SCENARIOS if not s.endswith("clean")])}, ensure_ascii=False)
`));
writeFileSync(join(dist, "sample-report.html"), made.demo.report);
delete made.demo.report;

// Numbers on the page come from the files the checks write, never from the page itself.
const card = (name) => JSON.parse(readFileSync(join(here, "..", "docs", "scorecards", name), "utf8"));
const half = card("with-half-the-logs.json");
const facts = card("facts.json");
const PLAIN = { complete: "Every record", week: "Only the last 7 days of sign-ins", no_directory: "No record of account changes", no_signins: "No record of sign-ins",
  no_ual: "No record of what was done in email and files", only_signins: "Sign-ins and nothing else" };
const shown = (rate) => (rate === 1 ? "100%" : `${Math.min(rate * 100, 99.9).toFixed(1)}%`);
const bars = half.board.filter((r) => PLAIN[r.cut]).sort((a, b) => b.detection_rate - a.detection_rate).map((r, i) =>
  `<div class="bar${i ? "" : " first"}"><span>${PLAIN[r.cut]}</span><i style="--v:${(r.detection_rate * 100).toFixed(1)}%"></i><b>${shown(r.detection_rate)}</b></div>`).join("");
const accused = half.board.reduce((sum, r) => sum + r.false_accounts, 0);
const board = `<h3>Hacked accounts found, with records missing</h3><p>${half.incidents} made-up incidents, graded again and again with one kind of record taken away. Innocent people accused across all of it: ${accused}.</p>${bars}`;
for (const page of ["index.html", "lab.html"]) {
  const path = join(dist, page);
  writeFileSync(path, readFileSync(path, "utf8").replaceAll("__CASE_ZERO_VERSION__", version).replaceAll("__SCENARIOS__", made.scenarios).replaceAll("__EVENTS__", made.demo.events.toLocaleString("en-US"))
    .replaceAll("__TESTS__", facts.tests.toLocaleString("en-US")).replace("<!--BOARD-->", board));
}
delete made.scenarios;
mkdirSync(join(dist, "data"), { recursive: true });
for (const [name, value] of Object.entries(made)) writeFileSync(join(dist, "data", `${name}.json`), JSON.stringify(value));
console.log(`Built dist/ for Case Zero ${version} on Pyodide ${pyodideVersion}: ${integrity.files} source files.`);
