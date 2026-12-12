# ADR 0001: Rebuild Case Zero as an offline Microsoft 365 BEC first responder

**Status:** accepted, 2026-12-12

## Context

Case Zero v2 is a SOC simulator (events, alerts, cases, hunting, intel,
playbooks). The v2.1 to v2.6 work added a detection proof engine: versioned
rules, recorded-event replay, graded expectations and verifiable proofs.

Two things changed the picture:

* Generic SOC case management already exists for free (TheHive, DFIR-IRIS,
  Security Onion, Wazuh), so the simulator does not replace anything.
* rsigma (Tiger Data, MIT) shipped Sigma corpus backtesting, CI gates and PR
  comments in 2026 and releases weekly, which covers most of the v3 plan.

Meanwhile business email compromise and funds-transfer fraud were 58% of
Coalition's 2025 cyber insurance incidents. Free M365 tools (Hawk,
Microsoft-Extractor-Suite and Analyzer-Suite, CISA Untitled Goose) stop at
CSV and spreadsheet output. Tools that produce a verdict and an insurer-ready
report (Huntress, Blumira, Todyl) only work for tenants that were already
being monitored before the incident.

## Decision

Rebuild Case Zero as an offline first responder for M365 BEC: drop in a
tenant's audit and sign-in exports, get a verdict on the first hour
questions, an evidence-linked storyline, a remediation checklist and a
client and insurer report.

The new product lives in `responder/`. It keeps the v2 engineering
principles: deterministic before AI, every claim cites a source record,
unsupported input says "cannot determine" rather than passing, rules are
versioned and regression-tested against labeled data, and outputs are
reproducible.

It runs locally (no Postgres, no hosted backend) because incident evidence is
sensitive and the user is often an MSP technician on a laptop.

The v2 application stays in `backend/` and `frontend/` until the responder
UI replaces it. The commit `6b29d25` (the last v2 commit on `main`) marks its final state.

## Consequences

* Week 1 adds ingestion with row-level provenance and a seeded synthetic
  scenario generator, because no openly licensed realistic BEC dataset
  exists.
* Later weeks add offline IP enrichment and baselining, a versioned
  detection pack graded against the scenarios, the verdict engine, the UI and
  the report.
* v2 detection-proof code (replay, grading, proof export) is reused as ideas
  and, where it fits, as code for regression-gating the detection pack.
