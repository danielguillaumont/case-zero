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
  "mona-sans.woff2": "@fontsource-variable/mona-sans/files/mona-sans-latin-wdth-normal.woff2",
  "commit-mono.woff2": "@fontsource/commit-mono/files/commit-mono-latin-400-normal.woff2",
  "LICENSE-mona-sans.txt": "@fontsource-variable/mona-sans/LICENSE",
  "LICENSE-commit-mono.txt": "@fontsource/commit-mono/LICENSE",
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
from datetime import datetime, timezone
from casezero import recall, showcase
from casezero.synth.tenant import SCENARIOS
json.dumps({"demo": showcase.demo(), "emails": showcase.emails(), "cases": showcase.cases(),
            "recall": recall.build(recall.payment("48200.00", "2026-11-11T09:00", "USD", "-05:00"), datetime(2026, 11, 11, 17, 0, tzinfo=timezone.utc), "us"),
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

// The picture at the top of the page: every record in the sample case, one line each, and the intruder's enlarged below.
function drawField({ start, people, verbs, marks }) {
  const DAY = 1440;
  const days = Math.ceil((Math.max(...marks.map((m) => m[0])) + 1) / DAY);
  const minutes = days * DAY;
  const TALL = { "signed in": 0.84, "sent an email": 0.66, "opened mail": 0.5, "email delivered": 0.26 };
  const tick = (x, top, room, verb) => { const h = (TALL[verb] ?? 0.66) * room; return `M${x.toFixed(2)} ${(top + (room - h) / 2).toFixed(2)}v${h.toFixed(2)}`; };
  const line = (rows) => rows.map(([m, lane, verb]) => tick((m / minutes) * 1000, lane * 10, 10, verbs[verb])).join("");
  const theirs = marks.filter((m) => m[3]);
  const [first, last] = [theirs[0][0], theirs.at(-1)[0]];
  const [from, to] = [first - 6, last + 8];
  const along = (m) => ((m - from) / (to - from)) * 1000;
  const clock = (m) => new Date(Date.parse(start) + m * 60e3).toISOString().slice(11, 16);
  const count = (verb) => theirs.filter((m) => verbs[m[2]] === verb).length;
  const when = (verb) => theirs.find((m) => verbs[m[2]] === verb)[0];
  const victim = people[theirs[0][1]];
  const notes = [[when("signed in"), `signs in as ${victim.split(" ")[0]}`, 2], [when("made a mail rule"), "hides the replies", 1],
    [when("opened mail"), `opens ${count("opened mail")} emails`, 0], [when("sent an email"), `sends ${count("sent an email")} emails about new bank details`, 0]];
  const day = (n) => new Date(Date.parse(start) + n * DAY * 60e3);
  const weekends = [...Array(days).keys()].filter((n) => [0, 6].includes(day(n).getUTCDay())).map((n) => `<rect class="weekend" x="${(n * 1000) / days}" width="${1000 / days}" height="${people.length * 10}"/>`).join("");
  const labels = [...Array(days).keys()].map((n) => `<span>${day(n).toLocaleDateString("en-GB", { weekday: "short", day: "numeric", timeZone: "UTC" })}</span>`).join("");
  const [l, r] = [(first / minutes) * 1000 - 1.5, (last / minutes) * 1000 + 1.5].map((x) => x.toFixed(2));
  return `  <figure class="field" aria-label="All ${marks.length} records from ${people.length} people over ${days} days. ${theirs.length} of them, in under two hours of one night, were the intruder using ${victim}'s account.">
    <div class="field-top"><p>Every line is one thing that happened in this office's email. <b>${marks.length.toLocaleString("en-US")}</b> in all. <b class="bad">${theirs.length} were someone else.</b></p><p id="readout" aria-hidden="true">Two weeks, ${people.length} people</p></div>
    <div class="days" aria-hidden="true">${labels}</div>
    <div class="lanes" aria-hidden="true"><ol>${people.map((p) => `<li${p === victim ? ' class="hit"' : ""}>${p}</li>`).join("")}</ol>
      <div class="plot" id="plot"><svg viewBox="0 0 1000 ${people.length * 10}" preserveAspectRatio="none">${weekends}<path class="beam" d="M${l} ${theirs[0][1] * 10 + 9}H${r}V${people.length * 10}H${l}Z"/><path class="ticks" d="${line(marks.filter((m) => !m[3]))}"/><path class="theirs" d="${line(theirs)}"/></svg><i id="cursor"></i></div></div>
    <svg class="fan" viewBox="0 0 1000 46" preserveAspectRatio="none" aria-hidden="true"><path class="beam" d="M${l} 0H${r}L1000 46H0Z"/><path d="M${l} 0 0 46M${r} 0 1000 46"/></svg>
    <div class="lens" aria-hidden="true"><svg viewBox="0 0 1000 10" preserveAspectRatio="none"><path class="theirs" d="${theirs.map((m) => tick(along(m[0]), 0, 10, verbs[m[2]])).join("")}"/></svg>${notes.map(([m, text, row]) => `<div style="--row:${row};left:${(along(m) / 10).toFixed(2)}%"><time>${clock(m)}</time>${text}</div>`).join("")}</div>
  </figure>`;
}
const field = drawField(made.demo.field);
// The lab's empty state: the same picture before anything has been found.
const blank = made.demo.field.marks.filter((m) => !m[3]).map(([m, lane]) => `M${(m / 20.16).toFixed(1)} ${lane * 12.5 + 3}v6.5`).join("");
made.field = { ...made.demo.field, minutes: Math.ceil((Math.max(...made.demo.field.marks.map((m) => m[0])) + 1) / 1440) * 1440 };
delete made.demo.field;
for (const page of ["index.html", "lab.html"]) {
  const path = join(dist, page);
  writeFileSync(path, readFileSync(path, "utf8").replaceAll("__CASE_ZERO_VERSION__", version).replaceAll("__SCENARIOS__", made.scenarios).replaceAll("__EVENTS__", made.demo.events.toLocaleString("en-US"))
    .replaceAll("__TESTS__", facts.tests.toLocaleString("en-US")).replace("<!--BOARD-->", board).replace("<!--FIELD-->", field).replace("__BLANK__", blank));
}
delete made.scenarios;
mkdirSync(join(dist, "data"), { recursive: true });
for (const [name, value] of Object.entries(made)) writeFileSync(join(dist, "data", `${name}.json`), JSON.stringify(value));
console.log(`Built dist/ for Case Zero ${version} on Pyodide ${pyodideVersion}: ${integrity.files} source files.`);
