# Case Zero v11 to v15: from strong tool to the one responders reach for first

v10 answers the first-hour questions for business email compromise across Microsoft 365, Google Workspace and Okta. It contains, drafts the letters, remembers decisions, takes custom checks and ships signed, attested builds. On 100 held-out seeds per scenario it catches every victim with no innocent account flagged, on tidy and noisy tenants alike.

This roadmap covers the next five releases. It comes from three sources: what comparable open source tools do that Case Zero doesn't, what attackers did to Microsoft 365 tenants in 2026, and what an attacker could do to Case Zero itself.

## What we learned

### From comparable tools

| Tool | Idea worth taking | Where it lands |
|---|---|---|
| [G1tLost/BEC](https://github.com/G1tLost/BEC) | Telemetry gaps reported as a first-class result with their own exit code; message-level views that join trace, URL click and post-delivery records | v12 (evidence integrity), v11 (exit codes) |
| [M365 Incident Response Console](https://github.com/fusiontechstrategies/M365-Incident-Response-Console) | Hash-chained, sequence-numbered action log so an edit or deletion breaks the chain; "evidence before action"; heuristics labelled as leads, not proof | v15 (case journal), v13 (leads) |
| [prodfail/m365-ir-toolkit](https://github.com/prodfail/m365-ir-toolkit) | Power Automate flows as persistence that survives a password reset; legacy-auth sign-ins checked against Conditional Access gaps | v11 |
| [JONeillSr/m365-incident-response](https://github.com/JONeillSr/m365-incident-response), [securigeek/M365-Investigation-Toolkit](https://github.com/securigeek/M365-Investigation-Toolkit) | Device-code blocking proof and read-only compromise assessment. Case Zero already covers both; the takeaway is that the field is crowded with PowerShell collectors and empty of tools that give a verdict and measure their accuracy. That stays Case Zero's edge. | positioning |
| [SigmaHQ](https://github.com/SigmaHQ/sigma) | The shared language for detections, with cloud rules for Microsoft 365 and Azure | v15 |
| DFIR MCP servers (Velociraptor, Cyber Triage) | Analysts now drive tools from AI assistants; the good servers are read-only and narrow | v14 |

### From 2026 attacker tradecraft

* **Rogue device registration.** After device code or AiTM phishing, attackers register their own Windows device in Entra ID with ROADtools. Its Primary Refresh Token survives a password reset and satisfies "registered device" Conditional Access. Huntress saw `DESKTOP-` plus eight hex characters as the device name, token replay from rented hosts with `node` or bare `Mozilla/5.0` user agents, and MFA methods wiped and re-registered within minutes ([Huntress](https://www.huntress.com/blog/token-replay-spray), [CSO](https://www.csoonline.com/article/4256610/microsoft-365-attackers-are-bypassing-password-resets-by-registering-their-own-rogue-devices.html)).
* **Mail-flow backdoors.** A backdoor admin with a service-account name, an inbound connector from an attacker domain that skips filtering, audit retention cut, MFA disabled for admins, and a second intrusion through the connector nobody removed ([Varonis](https://www.varonis.com/blog/m365-bec-attack)).
* **Token replay signals.** `AADSTS50133` means a revoked session is being replayed, so the attacker is still trying. `AADSTS53003` means the password was right and a policy stopped it.

### From thinking like an attacker who knows Case Zero

* **Log fields are attacker-controlled.** User agents, usernames, rule names and subjects carry whatever the attacker types. That already drives the CSV-injection guard and HTML escaping. Two paths are still open: terminal escape sequences in CLI output, and Unicode bidirectional and zero-width characters that make a rule name display as something else.
* **Prompt injection through logs.** Research in 2026 showed AI SOC agents following instructions planted in user agents and failed-login usernames ([SpiderLabs](https://www.levelblue.com/blogs/spiderlabs-blog/rogue-ai-agents-in-your-socs-and-siems-indirect-prompt-injection-via-log-files)). Any AI feature must treat log text as hostile, and the planted text is itself evidence.
* **Evasion.** An attacker who reads the detections can use a residential proxy in the victim's country, a current browser user agent, a plausible rule name and business-hours timing. Case Zero has never been measured against that attacker.
* **Anti-forensics.** Turning off mailbox auditing or unified audit ingestion, or bypassing audit for one account, makes the evidence quiet. Silence must not read as innocence.

## Rules that hold for every release

* Standard library only, offline by default, read-only against tenants. Nothing that leaves the machine without an explicit flag.
* No autonomous response. No AI or model that changes rules or verdicts by itself. AI features are optional and read-only, and every claim they make cites evidence the code checks.
* Every release passes the grading suite, the standard and noisy held-out scoreboards, byte-for-byte dataset rebuilds and the scale benchmark. Each release adds its own measured bar.
* Unsupported input fails loudly rather than producing a plausible wrong answer.

## v11: Beyond the mailbox

The attacker's 2026 playbook moved from inbox rules to the tenant: devices, connectors, admin accounts and audit settings. v11 follows them there.

* **M1. Rogue devices and token replay.** Device registered or joined from unfamiliar infrastructure shortly after a risky sign-in; Device Registration Service sign-ins from hosting networks; `DESKTOP-` plus eight hex names; MFA methods deleted and re-registered within minutes; replay attempts against revoked sessions (`AADSTS50133`) counted in "still active". The containment pack deletes the device and says why a password reset is not enough.
* **M2. Mail-flow and admin backdoors.** Inbound connectors, transport rules that redirect, BCC, or bypass filtering, remote-domain auto-forwarding, distribution groups stuffed with outside addresses, a new account given an admin role by a compromised identity, and Power Automate flows that forward mail.
* **M3. Defense evasion.** Unified audit ingestion off, mailbox auditing off or bypassed, audit retention shortened, Conditional Access policies weakened or deleted, per-user MFA disabled, domain federation changed. These are critical findings, and the coverage table marks the evidence after them as untrustworthy.
* **M4. New scenarios.** `device_registration` (device code phish, token replay, rogue device, MFA swap) and `mailflow_backdoor` (admin takeover, connector, transport rule, audit off) join the generator and the held-out scoreboard, with every published dataset still rebuilding byte for byte.

**Bar:** both new scenarios caught on all 100 held-out seeds, standard and noisy, and no innocent account flagged.

## v12: Attack-proof

v12 assumes the person who planted the logs, wrote the ZIP or crafted the browser history knows Case Zero.

* **M1. Can these logs be trusted?** An evidence-integrity section: audit switched off during the window, a user's activity going silent around attacker activity, duplicate record IDs with different content, timestamps in the future or after the export, records that don't fit their log's schema. The verdict says "compromised, and the evidence was tampered with" when that is what it shows.
* **M2. Hostile text, neutralised everywhere.** Terminal escape sequences and control characters stripped from CLI output; bidirectional overrides and zero-width characters shown as visible markers in the report, letters and exports; mixed-script names flagged. One sanitiser, used by every output, with a test corpus of hostile strings.
* **M3. The evasive attacker.** `evaluate --evasive` runs every scenario with residential proxies in the victim's country, current browser user agents, plausible rule names and business-hours timing. The scoreboard publishes what is still caught, honestly. Detections that only worked because the attacker was sloppy are strengthened, for example with session and token signals that a proxy can't hide.
* **M4. Fuzzed and pinned.** A standard-library fuzzer mutates real-format samples for every parser and the ZIP extractor; CI runs it on each pull request and fails on any crash other than a clean error. A threat model document covers each input. Workflow actions are pinned by commit, CodeQL and OpenSSF Scorecard run in CI, and the release is checked for a reproducible `.pyz`.

**Bar:** zero fuzzer crashes, the evasive scoreboard published with at least 90% of victims caught, and no innocent account flagged on any scoreboard.

## v13: Learns your tenant

Rules catch what someone has seen before. v13 adds explainable statistics that learn each tenant, in the standard library, with no model that can overrule the evidence.

* **M1. Behaviour profiles.** For every user and peer group: hours, networks, countries, devices, client apps and the mix of operations, with smoothing so a new user borrows from their peers. Each event gets a surprise score with the features that drove it.
* **M2. Sessions and sequences.** Events grouped into sessions; a sequence model learned from the tenant's own history flags improbable chains, such as a sign-in followed within minutes by a new inbox rule and bulk mail access.
* **M3. A calibrated risk score.** A small logistic model trained on the synthetic corpus ranks findings and states a calibrated confidence. Its coefficients, training data hash and evaluation ship with the release, with a model card. It orders and explains; it never adds or removes a finding by itself.
* **M4. Anomaly leads.** A report section for events no rule caught that the profiles find very unusual, each with its reasons and one-click pivots. The scoreboard measures lead precision, and the evasive attacker from v12 is the target.

**Bar:** calibration error under 5% on held-out seeds, lead precision published, and higher evasive-scoreboard recall than v12.

## v14: Ask the case

Analysts already work with AI assistants. v14 gives them a safe way to point one at a case.

* **M1. An MCP server.** `case-zero mcp` speaks the Model Context Protocol over stdio, read-only: verdict, findings, timeline, pivot, explain a finding, fetch a record, coverage. Every value that came from a log is returned inside a marked untrusted-data field.
* **M2. Ask, with citations the code checks.** `case-zero ask "..."` uses a local model server (Ollama, llama.cpp or anything OpenAI-compatible on localhost; a remote endpoint needs an explicit flag). Answers must cite record IDs; Case Zero checks every citation exists and every quoted value matches, and marks any sentence it can't back.
* **M3. Prompt injection as evidence.** Log text that addresses an AI tool ("ignore previous instructions", role tags, tool-call syntax) is spotlighted before it reaches a model, and becomes a finding: someone planted text aimed at your AI.
* **M4. Grounded drafts.** Optional model-written executive summary and customer explanation, with the same citation check, beside the deterministic report rather than replacing it. Tested with a scripted fake model and an injection corpus.

**Bar:** every planted injection in the corpus detected, no unverifiable citation passes the checker, and the deterministic report unchanged by any AI feature.

## v15: Flagship

* **M1. Sigma.** Run SigmaHQ's Microsoft 365 and Azure rules offline with a strict parser for the subset they use; anything unsupported is refused by name. Export custom checks as Sigma.
* **M2. The case journal.** Analyst notes, decisions and actions in a hash-chained, sequence-numbered journal inside the case, covered by the custody signature; two analysts' journals merge without losing either.
* **M3. Hand-off.** Export to DFIR-IRIS and TheHive case formats and MISP events beside the existing STIX and Timesketch outputs.
* **M4. Scale and polish.** Streaming ingest for ten-million-record tenants within a fixed memory budget, a documentation site built from `docs/`, and a README that shows the measured numbers beside the competitors' claims.

**Bar:** the 150-seat benchmark twice as fast as v10 at equal or lower memory, and every SigmaHQ Microsoft 365 rule either run or refused by name.
