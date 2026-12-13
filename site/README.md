# Case Zero site

The product page and **the lab**: Case Zero triage running in the visitor's browser tab.

The lab runs Case Zero's own Python code, unmodified, on [Pyodide](https://pyodide.org) (CPython compiled to WebAssembly). It calls the same `case-zero triage` and `case-zero demo` commands that run on a laptop. For the same evidence, the browser and the command line write the same case, with the same `case_sha256` fingerprint. CI checks this on every change: it triages one evidence file both ways and fails if the fingerprints differ.

## Privacy by construction

- **The page can't send evidence anywhere.** Its Content-Security-Policy is `connect-src 'self'` with no outside origins, so the browser itself blocks any request to another server.
- **Pyodide is served from the site.** The runtime is copied from the pinned npm package at build time, never loaded from a CDN.
- **Evidence stays in the tab's memory.** Files are read into memory and written to Pyodide's in-memory file system. Nothing is stored, and closing the tab discards it.
- **Reports are isolated.** Each report is shown in a sandboxed frame without same-origin rights. That frame's own policy allows no connections, so a report built from hostile logs can't reach the page or the network.

## Build and test

```sh
cd site
npm ci
npm run build                      # writes dist/
node test.mjs EVIDENCE.zip SHA256  # the browser build must give the CLI's case_sha256
python -m http.server -d dist 8000
```

`dist/build.json` records the Case Zero version, the Pyodide version and the SHA-256 of the code bundle the page loads.

## Hosting

`dist/` is plain static files, about 14 MB, most of it the Pyodide runtime. Every release attaches it as `case-zero-site.zip`. To run the lab with no network at all, unzip it and serve the folder locally. It also works on any static host.

The public copy at [case-zero-nine.vercel.app](https://case-zero-nine.vercel.app) is built from `main` through [`frontend/`](../frontend/README.md), the deploy root: it builds this folder, checks the result and serves `dist/` with headers that stop other sites from framing the page. The Frontend Build CI job runs the same build on every change.
