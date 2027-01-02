// Builds the Case Zero site for hosting. The site itself lives in ../site; this folder is the deploy root the
// host builds from. It installs the site's pinned dependencies, builds it, copies the result into dist/, and
// refuses to publish a build whose code bundle doesn't match the responder version in this checkout.
import { execFileSync } from "node:child_process";
import { cpSync, existsSync, readFileSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const site = join(here, "..", "site");
const dist = join(here, "dist");
const npm = process.platform === "win32" ? "npm.cmd" : "npm";

execFileSync(npm, ["ci", "--no-audit", "--no-fund"], { cwd: site, stdio: "inherit" });
execFileSync(npm, ["run", "build"], { cwd: site, stdio: "inherit" });

rmSync(dist, { recursive: true, force: true });
cpSync(join(site, "dist"), dist, { recursive: true });

const init = readFileSync(join(here, "..", "responder", "src", "casezero", "__init__.py"), "utf8");
const expected = /__version__ = "([^"]+)"/.exec(init)[1];
const build = JSON.parse(readFileSync(join(dist, "build.json"), "utf8"));
const required = ["index.html", "lab.html", "viewer.html", "home.js", "lab.js", "worker.js", "sample-report.html", "data/demo.json", "data/cases.json", "data/emails.json", "casezero.json", "pyodide/pyodide.asm.wasm", "fonts/mona-sans.woff2", "data/field.json"];
const missing = required.filter((name) => !existsSync(join(dist, name)));
if (missing.length) throw new Error(`site build is missing ${missing.join(", ")}`);
if (build.casezero !== expected) throw new Error(`site bundles Case Zero ${build.casezero}, this checkout is ${expected}`);
console.log(`dist/ holds the Case Zero ${build.casezero} site (${build.files} source files, Pyodide ${build.pyodide}).`);
