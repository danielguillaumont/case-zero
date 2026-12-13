# Architecture

Case Zero is one Python package, `casezero`, with no runtime dependencies. It runs the same code from the command line, as a local app, as a Windows executable, as a zipapp and in a browser tab on WebAssembly. This page explains how a pile of exports becomes a verdict, and why it is built this way.

## The pipeline

```mermaid
flowchart LR
    subgraph Collect["Collect (optional, read-only)"]
        G["Microsoft Graph<br/>sign-ins · audit · UAL · inbox rules · tenant settings"]
        GW["Google Reports API"]
        OK["Okta System Log"]
    end
    E["Evidence folder or ZIP<br/>any layout, JSON · NDJSON · CSV · browser history"]
    Collect --> E
    E --> I["Ingest<br/>stream, bound, hash every file,<br/>parse in parallel, de-duplicate"]
    I --> N["Normalized events<br/>each with file · line · record SHA-256"]
    N --> EN["Enrich offline<br/>ASN · country · hosting"]
    EN --> B["Baselines<br/>per user, per tenant"]
    B --> D["Detection pack<br/>45 detections + pivot<br/>+ your TOML checks + Sigma"]
    D --> V["Verdict engine<br/>first-hour answers per account"]
    V --> X["Case<br/>case.json, fingerprinted"]
    X --> R["Outputs<br/>report · exports · contain pack · letters ·<br/>clocks · review · ATT&CK layer · custody bundle"]
```

| Stage | Module | What it guarantees |
|---|---|---|
| Collect | `collect.py`, `collect_google.py`, `collect_okta.py` | Read-only scopes, device code sign-in, tokens only in memory. A refused endpoint is recorded, not fatal. |
| Read | `evidence.py`, `reader.py`, `browser.py` | ZIPs are bounded (size, count, ratio, paths), symlinks are skipped, files stream record by record up to 2 GB. |
| Ingest | `ingest.py`, `parsers/` | Every file hashed into the scope. Records that can't be used are reported with their location. Parallel parsing gives exactly the result of one pass. |
| Model | `model.py` | One `Event` shape for every source. Each event's ID is derived from the SHA-256 of its record, so evidence links are stable. |
| Enrich | `enrich.py` | Offline only: the logs' own ASN and country, an optional iptoasn file, and overrides. |
| Learn | `baseline.py`, `learn.py` | What is normal for each user. An address becomes familiar only by recurring across days, so one bad day can't poison it. |
| Detect | `detections.py`, `checks.py`, `sigma.py` | Each detection declares the sources it needs. If they are missing, it is reported as skipped, never as a pass. Sigma rules naming fields Case Zero doesn't read are refused. |
| Decide | `triage.py`, `risk.py`, `trust.py`, `posture.py` | Verdicts come from rules. The learned model only scores confidence. The trust check flags evidence that looks tampered with. |
| Present | `report.py`, `exports.py`, `handoff.py`, `attack.py` | All log text is escaped and defanged. Reports are single files with no outside requests. |
| Act | `contain.py`, `letters.py`, `clocks.py`, `review.py`, `verify.py` | Scripts are dry-run first and reviewed by a person. Letters are drafts. Deadlines come from times the responder gives. |
| Prove | `custody.py`, `journal.py` | Signed chain-of-custody bundle and a hash-chained case journal. |

## Design rules

1. **Deterministic.** No model decides a verdict, and no clock or random number reaches the case. The same evidence and version always give the same `case_sha256`, on Linux, Windows and in the browser. CI checks this on every change.
2. **Every claim cites evidence.** Answers, findings, facts in a notification sheet and rows in the review all carry event IDs. Each ID resolves to file, locator and record SHA-256 in the original export.
3. **Unknown is said out loud.** Missing sources, gaps in time, unreadable records, controls the export can't show and facts the evidence can't support are all written into the report. None of them is silently counted as a pass.
4. **Log content is hostile.** The attacker writes some of these logs: rule names, user agents, subjects. Inputs are bounded, terminal output is stripped of escape sequences, HTML is escaped, and text aimed at an AI tool is flagged and defanged before any model sees it. A fuzzer runs on every change.
5. **Read-only and offline.** Nothing leaves the machine unless a flag says so. Collection never writes to a tenant, and containment is a script a person runs.
6. **Standard library only.** No runtime dependencies means nothing to vet, a bill of materials that fits on a page, and code that runs unmodified on Pyodide.

## Parallel parsing

```mermaid
flowchart TB
    F["Large export<br/>(UAL-staff.json, 100 MB)"] --> S0["This process: records 0, 4, 8, ..."]
    F --> S1["Worker 1: records 1, 5, 9, ..."]
    F --> S2["Worker 2: records 2, 6, 10, ..."]
    F --> S3["Worker 3: records 3, 7, 11, ..."]
    S0 --> M["Merge by record number<br/>de-duplicate · count · order issues"]
    S1 --> M
    S2 --> M
    S3 --> M
    M --> EV["Same events, same counts,<br/>same issues as one pass"]
```

Each worker decodes the whole file, which is the cheap part, and parses only its share of the records, which is the expensive part. The main process takes one share itself, because results it makes itself need no copying back. Shares are merged by record number, and de-duplication, counting and issue order run once in the merged order. The result is therefore identical to a single pass, and the tests compare the two field by field.

Parallel parsing switches on by itself above 48 MB of evidence. It uses one worker per core, up to 8, and `CASEZERO_WORKERS` overrides the count. Where processes aren't available, as in a browser tab or a locked-down host, the same code runs in one process. A sweep across tenants already runs one tenant per process, so its workers never start pools of their own.

## Where it runs

```mermaid
flowchart LR
    SRC["responder/src/casezero"] --> CLI["case-zero (pip wheel)"]
    SRC --> PYZ["case-zero.pyz<br/>reproducible zipapp"]
    SRC --> EXE["case-zero.exe<br/>PyInstaller"]
    SRC --> APP["case-zero app<br/>local web UI"]
    SRC --> WEB["site/ lab<br/>Pyodide, in the browser"]
    SRC --> MCP["case-zero mcp<br/>read-only tools for an AI assistant"]
```

Every release file is built by `release.yml` from the tagged commit. Each one has a line in `SHA256SUMS`, a build provenance attestation and an entry in the CycloneDX bill of materials. The zipapp rebuilds byte for byte from the tag.

## How it is proven

| Proof | Where |
|---|---|
| More than 1,000 unit and integration tests, on Linux and Windows | `responder/tests`, CI jobs Responder Tests and Windows Executable |
| Held-out scoreboards: 100 seeds standard, 50 noisy, 100 evasive, with 0 innocent accounts allowed | `case-zero evaluate`, CI |
| Open dataset that must rebuild byte for byte | `datasets/bec-synth-v1`, `bec-synth-v2` |
| Fuzzing of every parser and the report | `tools/fuzz.py`, CI job Attack Resistance |
| Browser and command line give the same fingerprint | CI job Browser Site |
| 150-mailbox month within time and memory budgets | `case-zero bench`, CI |
| SigmaHQ cloud rules compile or are refused with a reason | `case-zero sigma check --strict`, CI |
| Threat model | [threat-model.md](threat-model.md) |
