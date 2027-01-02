<h1><picture><source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-on-dark.svg"><img alt="Case Zero" src="docs/brand/logo-on-light.svg" height="56"></picture></h1>

**A detective for hacked email. It tells you how they got in, what they did and what to do now, in plain words, and shows the records that prove it. Free, and it runs on your own computer.**

[![CI](https://github.com/danielguillaumont/case-zero/actions/workflows/ci.yml/badge.svg)](https://github.com/danielguillaumont/case-zero/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/danielguillaumont/case-zero)](https://github.com/danielguillaumont/case-zero/releases/latest)
![Python](https://img.shields.io/badge/python-3.12%2B-blue)
![Dependencies](https://img.shields.io/badge/runtime%20dependencies-0-brightgreen)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**[See it work](https://case-zero-nine.vercel.app)** · [Play spot the hacker](https://case-zero-nine.vercel.app/#game) · [Download](https://github.com/danielguillaumont/case-zero/releases/latest) · [Architecture](docs/architecture.md) · [Full feature guide](docs/features.md)

![Case Zero: find the intruder in your email. Two weeks of an office's email records, with the 27 that were someone else in red](docs/screenshots/readme/hero.png)

## The problem

Business email compromise is one of the costliest cybercrimes there is: [nearly $8.5 billion](https://www.nacha.org/news/fbis-ic3-finds-almost-85-billion-lost-business-email-compromise-last-three-years) in losses reported to the FBI from 2022 to 2024. An attacker steals one Microsoft 365 session, hides an inbox rule, reads the finance threads and sends "updated bank details" to your customers. The money is gone in a day or two.

The person who gets the call is usually an IT generalist or an MSP technician, not a forensics team. The free tools hand them thousands of rows of CSV. Correlating them, deciding what is real and writing it up for the owner and the insurer takes a specialist a day. The paid tools that give a verdict only work if you were already a monitored customer before the attack.

## What Case Zero does

Point it at a tenant's sign-in and audit logs (it can collect them itself, read-only) and it answers the first-hour questions for every account:

| Question | Example answer from the demo |
|---|---|
| **Was the account taken over?** | Compromised (confirmed): `quinn.larsen` |
| **How did they get past MFA?** | Adversary-in-the-middle phishing. A stolen session token, so a password reset alone won't remove them. |
| **What did they leave behind?** | Inbox rule `.` moving mail about *invoice, payment, wire, bank* to RSS Feeds |
| **What did they read and send?** | 18 messages opened, 3 "updated banking details" emails sent |
| **Are they still in?** | Assume yes. No reset, session revocation or rule removal after the last attacker activity. |
| **Who do I call about money?** | The three outside finance teams that got the fraudulent invoice |
| **Why did it work?** | Phishing-resistant MFA was required for admins only |

Every answer links to the exact log records it rests on (file, line and SHA-256). Nothing leaves the machine, and no AI model decides a verdict.

Every report opens on a page anyone can follow: what happened, then numbered steps with the page to open for each.

![The first page of a report: what happened and what to do now](docs/screenshots/readme/start-here.png)

![Attack timeline: every step links to its evidence](docs/screenshots/readme/timeline.png)

## Who it's for

* **IT leads and MSP technicians** who just got the "I think I clicked something" call and need a clear answer, not a spreadsheet.
* **Incident responders** who want the first-hour triage done in minutes so they can spend the day on the hard parts.
* **Breach coaches, insurers and owners** who need a plain-language report, a timeline and the legal notification deadlines.

## Use cases

* **"Is this email real?"** `case-zero email suspicious.eml` checks one message and answers in plain words. It never calls an email safe, because mail from a real, hacked mailbox passes every technical check. [Where it falls short](docs/scorecards/email-check.md).
* **"We already paid."** `case-zero recall` writes what to say to the bank, the facts for the police report and how many of the first 72 hours are left.
* **"Keep an eye on it for me."** `case-zero autopilot setup` runs a daily or weekly check and leaves one plain page. If no new logs arrive, it says so instead of calling the day quiet.
* **"Would my team notice?"** `case-zero spot` is a one-minute practice case, new every day.
* **"Did they get in?"** Triage one suspect mailbox, or every mailbox in the tenant, from a ZIP of exports.
* **Stop the money.** List every outside party that received payment-themed mail from the compromised account or from a lookalike domain, with what to tell them.
* **Contain it.** Generate reviewed, dry-run-first PowerShell for the compromised accounts, then check later logs to prove the cleanup held.
* **Tell the right people in time.** GDPR, NIS2, DORA, SEC, NYDFS and HIPAA deadlines, with a fact sheet filled from the case.
* **Close the gap.** Check the tenant's Conditional Access and consent settings against the controls that would have stopped this attack.
* **Watch many tenants.** One scheduled pass over every client tenant that alerts only when something changes.

![Money at risk: who to call while the payment can still be recalled](docs/screenshots/readme/money.png)

## Try it

**In the browser, nothing to install.** The [lab](https://case-zero-nine.vercel.app/lab.html) runs the real Python engine on WebAssembly inside the tab. Pick a demo incident or drop in your own export. The page blocks every outside connection, so your evidence never leaves it.

![The lab: real triage in a browser tab](docs/screenshots/readme/lab.png)

**On your machine.** Download `case-zero.exe` (Windows) or `case-zero.pyz` (any OS with Python 3.12+) from [Releases](https://github.com/danielguillaumont/case-zero/releases/latest):

```powershell
case-zero demo                                   # a synthetic tenant with an attack hidden in it
case-zero collect --tenant contoso.onmicrosoft.com --days 30 --triage
case-zero triage .\evidence.zip --out .\report   # or bring your own exports
case-zero explain .\report                       # what happened and what to do, in plain English
case-zero                                        # the app in your browser, or just double-click the download
```

It reads Microsoft 365 (Entra sign-ins and audit logs, the Unified Audit Log, message trace), Google Workspace and Okta, plus browser history or proxy logs to find the phishing click. The [feature guide](docs/features.md) covers every command.

## How it's built

```mermaid
flowchart LR
    E["Exports or ZIP<br/>Microsoft 365 · Google · Okta"] --> I["Ingest<br/>hash every record"]
    I --> B["Baselines<br/>what is normal per user"]
    B --> D["55 detections<br/>+ your TOML checks · Sigma"]
    D --> V["Verdict engine<br/>first-hour answers"]
    V --> O["Report · case.json · containment ·<br/>letters · deadlines · ATT&CK layer"]
```

| Property | How |
|---|---|
| **Zero runtime dependencies** | Pure Python standard library. One codebase ships as a CLI, a Windows exe, a zipapp, a local app and a WebAssembly build. |
| **Deterministic** | Same evidence, same case fingerprint, on every build. CI proves the browser and the CLI agree. |
| **Graded on unseen attacks** | 21 kinds of attack, all synthetic. `case-zero evaluate` redraws attacker IPs, user agents, timing and rule names per seed. CI fails below 95% detection or precision, or on a single innocent account flagged. Current score on held-out seeds, standard, noisy and evasive: **100%** of victims caught, **99.9%** finding precision, **0** false accounts. |
| **Graded with half the logs** | Real cases rarely have every log, so `case-zero scorecard` takes each one away and grades again. With sign-in logs and nothing else it still finds 78.5% of stolen accounts; with no Unified Audit Log, 91.8%. [The whole table, misses included](docs/scorecards/with-half-the-logs.md). `--labels` grades it on incidents you have already closed. |
| **Built to be attacked** | Log content is treated as hostile: bounded ZIPs, escaped output, text aimed at AI tools defanged, every parser fuzzed in CI. See the [threat model](docs/threat-model.md). |
| **Supply chain** | Reproducible builds, SBOM, SHA-256 sums and GitHub build provenance on every release file. |
| **Tested** | More than 1,200 tests on Linux and Windows, plus a 150-mailbox scale benchmark on every change. |

The labelled incidents are published as an open [CC0 dataset](datasets/bec-synth-v2/README.md) so anyone can test BEC detections against them. Design decisions are in [docs/architecture.md](docs/architecture.md) and [docs/adr](docs/adr/0001-bec-first-responder.md).

### What it can't do

* Every published score comes from made-up incidents. They are redrawn each time and built from documented attacks, but they are not real victims.
* It reads logs. If nobody kept them, it says what it can't know, and that is sometimes the whole answer.
* It advises. It never changes a tenant, and no AI decides a verdict.

## Learn more

| Doc | What's in it |
|---|---|
| [Feature guide](docs/features.md) | Every command and section of the report, in depth |
| [Architecture](docs/architecture.md) | The pipeline, the module map and what each CI job proves |
| [Threat model](docs/threat-model.md) | How Case Zero defends itself against hostile evidence |
| [Root cause](docs/root-cause.md) · [Reporting](docs/reporting.md) | Posture checks, deadlines and the post-incident review |
| [Changelog](CHANGELOG.md) · [Security](SECURITY.md) | Release history and how to report a vulnerability |

## Author

Built by **Daniel Guillaumont** · [@danielguillaumont](https://github.com/danielguillaumont). MIT licensed.
