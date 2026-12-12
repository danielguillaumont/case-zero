# Case Zero responder

Offline first responder for Microsoft 365 business email compromise (BEC).
Point it at a tenant's log export and it answers the first hour questions:
was the account compromised, how did they get in, what did they set up to
stay in, what did they touch, and are they still there.

> Status: v3 week 1. Ingestion, provenance and the synthetic scenario
> generator are done. Detections, verdict and report come next. See
> [ADR 0001](../docs/adr/0001-bec-first-responder.md).

## Install

Python 3.12 or newer, no third-party runtime dependencies.

```powershell
cd responder
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

## Try it on a synthetic incident

```powershell
.\.venv\Scripts\case-zero.exe generate --scenario aitm --seed 7 --out .\demo
.\.venv\Scripts\case-zero.exe ingest .\demo\evidence --out .\demo\events.ndjson
```

Scenarios: `clean`, `aitm` (adversary-in-the-middle session theft),
`mfa_fatigue` (push bombing, new MFA method, external forwarding) and
`oauth_consent` (illicit consent grant, no attacker sign-in). Each writes
`evidence/` in the layout Microsoft-Extractor-Suite produces and a separate
`ground_truth.json` listing every attacker record and every benign
look-alike. Data uses RFC 5737 addresses and `.example` domains only.

## Supported inputs

| Log | Shapes |
|---|---|
| Unified Audit Log | Purview audit search CSV (`AuditData` column); AuditData JSON from Microsoft-Extractor-Suite or the Management Activity API |
| Entra sign-in logs | Microsoft Graph `signIn` JSON (v1.0 or beta); Entra portal CSV download |
| Entra audit logs | Microsoft Graph `directoryAudit` JSON |

Files can be JSON arrays, NDJSON or CSV, in any folder layout. Records are
recognized by shape, not by file name.

## Guarantees

* **Provenance.** Every event carries the file, line or array index, the
  record's own ID and a SHA-256 of the canonical record. Every input file is
  hashed into the ingest report.
* **Nothing silently dropped.** Unparseable, unrecognized and duplicate
  records are counted and reported with their location.
* **Untrusted input.** Symlinks are skipped, file, line and record counts are
  bounded, and log content is only ever read as data.
* **Overlapping exports** are de-duplicated by record hash.

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest
```
