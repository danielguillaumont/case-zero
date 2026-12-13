// Builds the static site into dist/: the pages, the Pyodide runtime copied from the pinned npm package (so the
// site never loads code from a third-party CDN), and Case Zero's own Python source as one JSON bundle.
import { createHash } from "node:crypto";
import { cpSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const dist = join(here, "dist");
const source = join(here, "..", "responder", "src", "casezero");
const runtime = join(here, "node_modules", "pyodide");
const RUNTIME_FILES = ["pyodide.mjs", "pyodide.asm.mjs", "pyodide.asm.wasm", "python_stdlib.zip", "pyodide-lock.json"];

rmSync(dist, { recursive: true, force: true });
mkdirSync(join(dist, "pyodide"), { recursive: true });
cpSync(join(here, "src"), dist, { recursive: true });
for (const name of RUNTIME_FILES) cpSync(join(runtime, name), join(dist, "pyodide", name));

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
for (const page of ["index.html", "app.js"]) {
  const path = join(dist, page);
  writeFileSync(path, readFileSync(path, "utf8").replaceAll("__CASE_ZERO_VERSION__", version));
}
console.log(`Built dist/ for Case Zero ${version} on Pyodide ${pyodideVersion}: ${integrity.files} source files.`);
