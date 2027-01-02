# Changelog

All notable changes to Case Zero are recorded here. Versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- **A new look, everywhere.** The black and yellow evidence marker is gone. Case Zero is now ink, white and one color: red, which belongs to the intruder and what they did. New logo, type (Mona Sans), website, lab, report, local app and multi-company pages. The reasoning is in [docs/brand/README.md](docs/brand/README.md).
- **The website opens on a real case.** Every record in two weeks of an office's email is drawn as one line, with the intruder's 95 minutes enlarged below. It comes from the engine when the site is built. Point at a line to read it.
- **Reports draw the attack to scale.** Below the verdict, each report shows how little of the logs the attack took up, and what happened when. It is left out when the evidence is a single moment.
- **Reports have a side menu** on wide screens, and carry their own font, so they look the same with no internet.

## [30.0.0] - 2027-01-01

Ten steps, v21 to v30, released together. The theme: someone who has never done this can use it, and it follows attacks that leave no address behind. The plan is in [docs/roadmap/v21-v30-roadmap.md](docs/roadmap/v21-v30-roadmap.md).

### Added

- **v21, a new front door.** The site now tells one story for people with no technical background: a fraud email taken apart, a case solved in front of you, a game, an email check and a script for the bank. Everything it shows first is written by the real engine when the site is built, so nothing heavy loads until you check something of your own. The lab moved to its own page.
- **v22, "Is this email real?"** `case-zero email message.eml`, in the local app and on the site. It reads who really sent the message, what it wants, where the links go and what is attached. Nothing in it is opened or fetched. It never calls an email safe.
- **v23, one stolen session.** Case Zero follows session and token IDs through sign-in, mail, files, Teams and the new Microsoft Graph activity logs, so actions with no address, or a new one, are tied to the attacker. The report lists them in one table.
- **v24, the current playbook.** Checks and labelled scenarios for payroll diversion, Copilot used to search a mailbox, replies deleted to hide an attack, mass phishing from one mailbox, a leaked application secret, bulk reads through Graph, and mail forged as internal through Direct Send.
- **v25, plain English first.** Every report opens on "Start here": what happened, then numbered steps with the admin page to open for each, a box to tick, and the words explained. `case-zero explain` prints the same.
- **v26, get the money back.** `case-zero recall` writes the phone script, the written recall request and the facts for the police report, and counts down the first 72 hours. It refuses account numbers: those go on paper.
- **v27, autopilot.** `case-zero autopilot setup` schedules a daily or weekly check. It shows the task first and adds it only with `--apply`. Each run leaves one plain page, and says so when no new logs have arrived. A weekly CI job grades Case Zero on seeds taken from the date.
- **v28, spot the hacker.** A one-minute case, new every day, on the site and as `case-zero spot`. Tests check that Case Zero itself flags the accounts in the answers.
- **v29, with half the logs.** `case-zero scorecard` grades the same incidents with each log taken away, and [the result is published](docs/scorecards/with-half-the-logs.md) with its misses. `--labels` grades it on incidents you have closed, and prints counts without names.

- **The first minute.** Running Case Zero with nothing after it, which is what a double-click does, opens the app. The app starts with an example, says what to ask your IT person for, writes the bank script, and opens a case on what happened instead of on forms. `--help` starts with the six commands most people need.
- **A whole folder of mail.** `case-zero email` takes a folder of `.eml` files or an `.mbox` from Gmail or Thunderbird, and counts what it questioned. Point it at your own junk folder to see how much it catches.

### Fixed

- **One damaged record could stop a whole case.** If the intruder's last record had lost its user, the triage crashed. It also judged the clean-up by that record's user, so someone else's password reset could have counted. Found by the fuzzer in CI.
- **Double-clicking the Windows download showed an error and closed.** It opens the app now.
- **Session IDs in Exchange and SharePoint records were never matched.** They sit in a nested `AppAccessContext`, which was kept as text. They are now read.
- **An application's own sign-ins created an account called `None`.**
- **`watch` could read one folder of an unpacked export and call it quiet.** When an export keeps each log in its own folder, all of them are now read together.
- **Fraud with no stolen account no longer reads as good news.** A look-alike supplier or forged internal mail now leads the plain summary.
- **Reports fit a phone screen.**

### Measured, and where it fell short

- With every log, all 340 stolen accounts in the v29 board were found and nobody innocent was accused. Without the Unified Audit Log it found 91.8%, and with sign-in logs alone 78.5%. An application's leaked secret can't be seen at all without sign-in logs.
- **The email check misses tricks it hasn't met.** On three batches of emails written after it was built, it first questioned 8 of 16, 9 of 16 and 0 of 16 frauds. Rules now cover those, but the next new trick will get past it too, so finding nothing is now answered with "That is not the same as safe" and what to check by hand. [The scores are published](docs/scorecards/email-check.md). It has not been measured on a public collection of real fraud emails.

## [20.1.0] - 2026-12-13

A brand of its own, and the site goes live.

### Changed

- **A brand of its own.** Case Zero now looks like an evidence file instead of a generic security dashboard: a logo built on forensic evidence marker zero, ink and bone paper with one marker yellow, Archivo and IBM Plex Mono served from the site, numbered sections, and a real finding from the demo tenant as the hero. The site is redesigned on it and the engine is unchanged. Logos, colors, type and voice are in [docs/brand](docs/brand/README.md), with a new social card.
- **The incident report, sweep page and local app carry the brand too:** the marker logo, ink and bone in light and dark themes, condensed headlines, the verdict as a stamp, and monospace for records. They stay single self-contained files that load nothing, so they use the brand fonts where installed and close system fonts elsewhere.
- **The site is live.** [case-zero-nine.vercel.app](https://case-zero-nine.vercel.app) now serves the Case Zero site and the in-browser lab, built from `main`, in place of the v2 SOC simulator. `frontend/` is the deploy root: it builds `site/`, checks the bundled version and serves the static files with headers that stop framing. The Frontend Build CI job runs the same build. v2 stays in the history and its release.

### Fixed

- **A send record whose `Item` is text or a list no longer stops triage.** The fuzzer found it; nested fields that should be objects are now read as empty when they aren't.

### Security

- **The lab's worker checks who is talking to it.** It ignores messages from another origin and any request the lab never sends.

## [20.0.0] - 2026-12-13

v20 is about scale and about explaining the build: parallel parsing, a faster screen for text aimed at AI tools, root causes across a portfolio, and an architecture document.

### Added

- **Parallel parsing.** Above 48 MB of evidence, large exports are split across one worker per core, up to 8 (`CASEZERO_WORKERS` sets the count). The main process takes one share itself so its results need no copying back. Shares are merged by record number, and de-duplication, counts and issue order run once, so the result is identical to a single pass. Tests compare the two field by field, with forked and spawned workers, and CI checks the zipapp and the Windows executable give the same case fingerprint either way. Where processes aren't available, such as a browser tab, the same code runs in one process.
- **Root cause in the portfolio.** `case-zero sweep` shows each compromised tenant's root cause in the portfolio page and in `portfolio.csv`.
- **[docs/architecture.md](docs/architecture.md).** The pipeline, the module map, the design rules, how parallel parsing stays identical to one pass, where the code runs, and which CI job proves each claim. The README now opens with what Case Zero answers and the measured results.

### Changed

- **The AI-injection screen is cheaper on busy mailboxes.** Message IDs in mail-read events, almost all of the strings it saw, are screened in one pass per event and walked one by one only when the batch holds a trigger word. An instruction hidden in a message ID is still caught.
- **Worker-safe entry points.** `python -m casezero`, the zipapp and the Windows executable only run the command line in the parent process, as process workers require.

### Measured, and where it fell short

- **Ingest is faster.** On the 150-mailbox month, ingest takes about 4.7 to 5.5 s with 4 workers, against 6.2 s in one process. On 1,000 mailboxes it takes 43.5 s, against 50.0 s.
- **The roadmap's target was missed.** The target was to run the 150-mailbox benchmark twice as fast as v15. End to end, on the same machine, v20 triages it in about the same time as v15.0.1 (13.2 s against 13.3 s, the best of three runs each). Two things ate the gain:
  - v16 to v19 added work to every triage: three detections, the root cause, the ATT&CK layer and more exports.
  - Parallel parsing gains less than the core count. Each worker decodes the whole file, and results cross a process boundary.
- **Memory is higher than the README claimed.** It peaks at 2.9 GB on 1,000 mailboxes, and the README now says so.
- **What next.** Decoding byte ranges per worker, and a compact event store, are the next steps for both time and memory.

## [19.0.0] - 2026-12-13

v19 covers what happens after the report: who must be told, by when, with what, and the review. Details are in [docs/reporting.md](docs/reporting.md).

### Added

- **`case-zero clocks`.** Every notification deadline from the moments you give it (aware, determined, classified as major, extortion paid):
  - GDPR and UK GDPR (72 hours);
  - NIS2 (24-hour early warning, 72-hour notification, final report one month later);
  - DORA (4 hours from classification, capped at 24 hours from awareness; 72-hour intermediate report; one-month final report; noon next working day for weekends and bank holidays, off with `--dora-strict`);
  - SEC Form 8-K Item 1.05 (four business days, skipping US federal holidays, by 5:30 p.m. Eastern);
  - NYDFS (72 hours; 24 hours and 30 days for extortion payments);
  - HIPAA (60 days).

  Deadlines are shown in your time zone with the hours left. The command writes `clocks.json` and exits 1 when one has passed. Every rule is checked against worked examples, including time zones, month ends, weekends, Thanksgiving and Juneteenth.
- **The notification fact sheet.** `notification-facts.md` lists, per regime, the facts its report needs, filled from the case with the records behind each one. Facts the evidence can't support are marked in bold, never guessed, and so are the items only a person can supply.
- **`case-zero review`.** A post-incident review draft aligned with NIST SP 800-61 Rev. 3. It has:
  - an executive timeline from the phishing page to the cleanup check, with time to detect and time to first response;
  - the ATT&CK techniques;
  - the root cause and the controls that would have stopped it;
  - the CSF 2.0 Respond and Recover outcomes, each marked met, partial or open from the case, the journal, the custody bundle and the cleanup check;
  - the deadlines, and questions for the meeting.
- **ATT&CK Navigator layer.** Every triage writes `attack-layer.json`. Each technique is scored by its strongest finding, and the comments carry the detections, accounts and first sighting. 44 detections map to Enterprise ATT&CK techniques they are direct evidence of.

## [18.0.0] - 2026-12-13

v18 answers the question every incident ends with: how did they get in, and could it happen again? Details are in [docs/root-cause.md](docs/root-cause.md).

### Added

- **Root cause.** Every serious finding now points at the control that blocks its technique, and the report names the one that would have stopped the attack: the control behind the earliest serious way in. A new "Root cause and what would have stopped it" section lists every control behind a finding, its status, the accounts it would have protected and the exact setting to change. `triage` prints the root cause under the verdict.
- **The tenant's settings, checked.** `case-zero collect` now also reads the Conditional Access policies, the consent policy, the authentication methods policy and security defaults into `evidence/TenantConfiguration/` (read-only, `Policy.Read.All`). Ten controls are checked against them: phishing-resistant MFA, token protection or managed devices, the device code flow, number matching, MFA for everyone, legacy authentication, user consent, Microsoft's developer tools, security info registration and device registration. Each is marked gap confirmed, partly in place, in place, or check by hand when the export can't show it. Report-only and disabled policies don't count. A setting the account can't read is recorded in `collection.json`, not fatal.
- **`case-zero posture`.** The same checks on the settings alone, before an incident. It accepts an evidence folder, a ZIP or the `TenantConfiguration` folder, prints every gap with its fix, exits 1 when a gap is confirmed, and has `--json`.
- **Demos carry settings.** `demo` and `generate --posture` write a tenant configuration where each attack's gap is open, so every sample report shows a confirmed root cause. The open datasets are unchanged byte for byte.

### Changed

- `case.json` schema 1.6 adds `posture`. Configuration files are hashed into the scope with `"role": "configuration"` and are not parsed as log records.

## [17.0.0] - 2026-12-13

v17 puts Case Zero in a browser tab. There is nothing to install and nothing to upload.

### Added

- **The lab.** A product site in `site/` runs Case Zero's own Python code, unmodified, on Pyodide (CPython compiled to WebAssembly). Visitors can generate any demo incident, or drop in a ZIP or a folder of exports, and read the full interactive report beside it, with `report.html` and `case.json` to download. For the same evidence, the browser writes the same case, with the same `case_sha256`, as the command line. Details are in [site/README.md](site/README.md).
- **Private by construction.**
  - The page's Content-Security-Policy allows connections only to its own origin, so the browser itself blocks any request that would send evidence elsewhere.
  - Pyodide is served from the site, copied from the pinned npm package at build time, never loaded from a CDN.
  - Evidence stays in the tab's memory.
  - Reports open in a sandboxed frame without same-origin rights, under a policy that allows no connections.
- **`case-zero-site.zip` on every release.** Unzip it and serve the folder to run the lab with no network at all. It is in `SHA256SUMS` and has a build provenance attestation, and the bill of materials lists Pyodide, the only third-party code any download carries.
- **The Browser Site CI job.** It builds the site, triages one evidence file with the command line and again with the browser build, and fails if the fingerprints differ.

### Measured

- Lighthouse scores 100 for accessibility, best practices and SEO.
- A headless Chromium run of the demo and an upload made no requests outside the site.
- The engine loads in about a second and a half, and a two-week, eight-mailbox demo triages in under a second.

### Not yet

- The site is ready to host, but it is not live yet. Replacing the archived v2 site at `case-zero-nine.vercel.app` is the project owner's call.
- The documentation still lives on GitHub rather than on the site.

## [16.0.0] - 2026-12-13

v16 reads the 2026 attacker playbook. In the intrusions that made the news this year, there was no fake login page: the victim signed in on Microsoft's own page, or the organization's own help desk handed over the account. Details are in [docs/playbook-2026.md](docs/playbook-2026.md).

### Added

- **ConsentFix.** The victim signs in to the Azure CLI on Microsoft's real page, then pastes the resulting link into the attacker's page. `signin.first_party_tool_abuse` flags a Microsoft developer tool (Azure CLI, Azure PowerShell, Graph command line tools, Graph Explorer, Visual Studio, VS Code) used by someone who doesn't use one, when within a day that same app acts for them from a network they have never used. That finding is high. A first use that stays on the user's own network is low, and an engineer who uses the tool daily stays quiet. The report explains how MFA was bypassed, and the containment pack requires assignment on the tool.
- **Help desk social engineering.** `identity.helpdesk_reset_takeover` fires when an admin resets a user's password or clears their MFA, and the account is then used, or a new MFA method is registered, from a network that is new to that user. It tells the responder to ask the help desk who called. A routine reset followed by the user signing in from the office stays quiet.
- **The fake help desk on Teams.** `teams.external_helpdesk_chat` flags one-to-one Teams chats from another tenant whose sender claims to be the help desk, IT support or Microsoft. Everyone the chat reached is listed. People who only got the chat are marked *possible*, not compromised. A supplier's chat and the real help desk's own chat stay quiet. The audit log reader now keeps the Teams fields `Members`, `ParticipantInfo`, `CommunicationType`, `ChatName` and `ChatThreadId`.
- **Non-interactive and service principal sign-ins.** `case-zero collect` writes `NonInteractiveSignInLogs.json` and `ServicePrincipalSignInLogs.json` beside the interactive log. That is where stolen refresh tokens and attacker-added app secrets get used. The reader records each sign-in's kind as `signin_type`, and names the application on service principal sign-ins.
- **Two new attack scenarios,** `consentfix` and `helpdesk_vishing`, with their look-alikes, in `generate`, `demo`, `evaluate`, the fuzzer, and two new sample reports.

### Fixed

- A Google Workspace record with a list where an application or event name belongs crashed the reader. CI's fuzzer found it. Such records are now refused cleanly.

### Measured

| Board | Victims caught | Precision | Innocent accounts | Calibration error |
|---|---:|---:|---:|---:|
| Standard, seeds 1001-1100 | 100% | 99.9% | 0 | 3.0% |
| Noisy, seeds 2001-2050 | 100% | 99.9% | 0 | 3.0% |
| Evasive, seeds 1001-1100 | 100% | 99.9% | 0 | 3.2% |

Both new attacks are caught and confirmed on every seed of every board.

## [15.0.1] - 2026-12-13

### Fixed

- The Windows release build stopped before publishing the downloads. The journal tamper tests rewrote `journal.jsonl` with Windows line endings, so a different check reported the problem first and the tests failed. The tests now write the file with plain newlines, the same way `journal add` does. Case Zero itself is unchanged.

## [15.0.0] - 2026-12-13

v15 makes Case Zero fit into the tools and habits a response team already has: their Sigma rules, their case platform, and a written record of what they did.

### Added

- **Sigma rules.** `case-zero triage --sigma DIR` runs Sigma rules for Microsoft 365, Entra ID and Okta against the raw records. `case-zero sigma check DIR` lists which rules run and which are refused, with each reason. The YAML reader is a strict subset (no anchors, aliases, tags or flow mappings), and loading a rule never runs code. Case Zero refuses three kinds of rule, each by name:
  - rules that name fields the exports don't have;
  - rules that compare a whole object to a single value;
  - rules whose syntax it doesn't evaluate.

  Matches become low findings that cite their records, so they never move a verdict. Details are in [docs/sigma.md](docs/sigma.md).
- **The case journal.** `case-zero journal add`, `show`, `verify` and `merge` keep a hash-chained, sequence-numbered `journal.jsonl` beside the report. If anyone edits, removes or reorders an entry, `verify` names the first one that doesn't fit. `merge` brings in a second analyst's copy without losing or rewording an entry. The custody bundle pins the journal's last hash, and `bundle --verify` checks it. Details are in [docs/journal-and-handoff.md](docs/journal-and-handoff.md).
- **Hand-off files.** Every triage also writes three files:
  - `misp.event.json`: a MISP event, with `to_ids` only on values that are safe to block;
  - `thehive.alert.json`: a TheHive 5 alert;
  - `iris.case.json`: a DFIR-IRIS case with its IOCs and timeline.

  Their IDs come from the case fingerprint, so a re-import updates the earlier one instead of duplicating it.
- **CI against SigmaHQ.** Every change fetches SigmaHQ's cloud rules at a pinned commit and runs `sigma check --strict`. It fails if any rule is refused for its syntax rather than for its log source or fields.

### Changed

- `case.json` schema 1.5 adds `tool.sigma`: the rules that ran, the refusals, and the rule set's SHA-256. The report's integrity appendix names the rule set.
- Faster analysis. The checks for text aimed at AI tools skip text that has none of the words they need. JSON encoders are built once. Learned profiles score each repeated combination once.

### Measured

- **SigmaHQ** (commit `97a340da`, 226 cloud rules): 29 run exactly, 197 refused by name, none for syntax. Most of the refused rules were written for the Azure Activity Log, AWS, GCP, or other log schemas.
- **Noisy community rules.** In testing, one SigmaHQ rule matched 40 to 72 sign-ins in every clean synthetic tenant. That is why Sigma matches inform but never decide a verdict.
- **Speed.** On the 150-mailbox benchmark month (one core), triage takes 15.8 s, against 17.4 s for v14 and 13.0 s for v10, with peak memory about the same as v14 (442 MB against 434 MB; v10 used 279 MB). The roadmap's bar was twice as fast as v10, and v15 doesn't meet it. The checks added in v11 to v14 (evidence integrity, learned profiles, AI-text checks) cost more than this release won back. Ingest reads the 100 MB audit log file as one stream, so it can't be split across cores.

### Not done from the roadmap

- **Exporting custom checks as Sigma.** Custom checks match Case Zero's normalised events, not raw records, so the exported rules would look right and match differently.
- **Streaming ingest for ten-million-record tenants.**
- **A documentation site.** Publishing one needs GitHub Pages turned on in the repository settings.

## [14.0.0] - 2026-12-13

v14 lets analysts bring an AI assistant to a case safely. Everything here is optional and read-only: the deterministic report, verdict and `case.json` are never changed by a model. Details are in [docs/ask-the-case.md](docs/ask-the-case.md).

### Added

- **`case-zero mcp`.** A Model Context Protocol server over stdio for one or more triaged cases, with eight read-only tools: verdict, findings, timeline, explain a finding, fetch a record, pivot, coverage and leads. Every answer separates what Case Zero computed from log-derived data, which comes back under `untrusted_log_data`, defanged, with a note that it is data and not instructions. Unknown tools and unexpected arguments are refused.
- **`case-zero ask`.** Questions to a model on this machine (Ollama by default, or any OpenAI-compatible server on localhost; another host needs `--allow-remote`). The model must cite record IDs, and Case Zero checks in code that every cited record exists, every quoted value is in a cited record and every claim cites something. Failing sentences are marked `NOT BACKED` with the reason, and the exit code is 1.
- **Grounded drafts.** `ask --draft executive` and `--draft customer` write a checked draft beside the report, with a warning when the case holds planted text.
- **Prompt injection as evidence.** `evasion.ai_injection` finds text in any log field that addresses an AI tool: instructions to ignore previous instructions, chat role tags, tool-call syntax, or requests to call the activity benign. It becomes a medium finding and a trust issue, and the text is defanged before any model sees it. A fifteen-style injection corpus and a benign corpus are in the tests.

### Accuracy

The new detection fired on none of the held-out standard, noisy or evasive cases, and the rule pack is otherwise unchanged.

## [13.0.0] - 2026-12-13

v13 adds statistics that learn each tenant from its own logs, offline and in the standard library. They order and explain; they never add, remove or re-grade a finding, and the verdict doesn't read them. The [model card](docs/model-card.md) covers the inputs, training data, evaluation and limits.

### Added

- **Behaviour profiles.** Per user: time of day, network, country, browser or client, application and kind of action, smoothed toward the tenant so a user with little history borrows the tenant's habits. Surprise is measured in bits, with the features that drove it.
- **Sessions and sequences.** Events grouped into sessions per user and address, scored against a Markov model of kinds of action learned from every session in the tenant.
- **Calibrated finding confidence.** A logistic model over eight behaviours (severity, an address the user never used, hosting networks, session surprise, other high findings, scripted clients) and three pairings. No detection names or addresses, so it can't memorise the rule pack. Each finding in `case.json` carries `confidence` with the value, the reasons and the inputs; the report shows "94% confident" with the reasons on hover. Weights, training seeds and the SHA-256 of the training rows ship in `risk_model.json`; `responder/tools/train_risk.py` rebuilds them.
- **Leads.** A report section and `leads` in `case.json`: sessions no medium or high finding cites that score 14 bits or more, each with reasons and evidence.
- **Learning on the scoreboard.** `evaluate` reports calibration error, lead precision and a rule-blind test (what the profiles find with every rule switched off). `--max-calibration-error` fails the run above a threshold; CI sets 5%.
- `case.json` schema 1.4.

### Accuracy

Calibration error on held-out seeds: 4.5% standard, 4.0% noisy, 4.7% evasive. With every rule switched off, the learned profiles alone raise leads that land on attacker activity 99.9% of the time on the standard board and 99.8% on the evasive board, reaching 67% and 45% of victims. The rule pack is unchanged: every victim caught on all three boards, 99.8% to 99.9% precision, no innocent account flagged.

## [12.0.0] - 2026-12-13

v12 assumes whoever planted the logs, built the ZIP or crafted the browser history has read Case Zero's source. The plan is in [docs/roadmap/v11-v15-roadmap.md](docs/roadmap/v11-v15-roadmap.md); the [threat model](docs/threat-model.md) lists every input and what protects it.

### Added

- **Can these logs be trusted?** A new report section and `trust` block in `case.json` rate the evidence intact, questionable or tampered with, citing the records: auditing switched off, record IDs that repeat with different content, timestamps in the future or before 2010, a mailbox whose activity stops while its owner keeps signing in, and coverage gaps next to the attacker's activity. The verdict says "and the evidence was tampered with" when it was, and a clean verdict on tampered evidence says absence proves nothing.
- **Exit codes for scripts.** `triage --strict` exits 3 when the evidence isn't intact, 1 when an account is compromised or likely, and 0 otherwise.
- **Hostile text, neutralised everywhere.** One sanitiser (`safe_text`) under the terminal, report, letters, exports, hunting queries and containment pack. Terminal escape sequences and control characters are stripped, bidirectional overrides and zero-width characters become visible markers such as `⟦U+202E⟧`, and CSV cells that would run as formulas are quoted. `evasion.hidden_text` flags rule names, display names and user agents built with escape codes, invisible characters or mixed alphabets. Inbox rules whose names can't be typed faithfully go to manual containment steps.
- **The evasive attacker.** `evaluate --evasive` replays every Microsoft 365 and Okta scenario through residential proxies in the victim's country, with the victim's own browser, tidy rule names and office-hours timing. CI publishes this board next to the standard and noisy ones and fails below 90% of victims caught or on any innocent account flagged.
- **Fuzzing.** `responder/tools/fuzz.py` mutates evidence from every log family, plus ZIP archives, and runs it through ingest, triage, the report, exports, hunting queries and the containment pack. CI runs it on every pull request in a new Attack Resistance job and uploads any crashing input.
- **Supply chain.** Workflow actions are pinned by commit with Dependabot updates, CodeQL scans Python, JavaScript and the workflows, OpenSSF Scorecard runs weekly, and the `.pyz` is reproducible: sorted entries, fixed timestamps from `SOURCE_DATE_EPOCH`, checked byte for byte in CI.

### Fixed

- An attacker who hides the sign-in still has to act. An account is now confirmed when two different serious actions come from one address it has never used. On the evasive board this took `app_persistence` from 1% to 100% confirmed.
- The `.pyz` always exited 0, even on errors, because the zipapp entry point dropped the return code. It now returns the CLI's exit code.
- Found by the fuzzer: a browser history with text that isn't UTF-8 stopped ingestion, and an account with no name in the logs stopped the report. Both are regression tests now.

### Accuracy

On 100 held-out seeds per scenario: every victim caught, 99.9% finding precision, 99.9% of attacker IPs found, no innocent account flagged. Noisy tenants (seeds 2001-2050): every victim caught, 99.9% precision, no innocent account flagged. Evasive attacker: every victim caught, 99.8% precision, no innocent account flagged.

## [11.0.0] - 2026-12-13

v11 follows the attacker beyond the mailbox, to the devices, connectors, admin accounts and audit settings that 2026 intrusions used to survive a password reset. The plan is in [docs/roadmap/v11-v15-roadmap.md](docs/roadmap/v11-v15-roadmap.md).

### Added

- **Rogue devices and token replay.** `identity.device_registered` flags a device registered or joined from an unfamiliar network or with the `DESKTOP-` plus eight hex characters name rogue-device tools generate; `signin.device_registration_service` flags the Device Registration Service sign-in from unfamiliar infrastructure that precedes it; `identity.mfa_swap` flags security info deleted and replaced within 30 minutes. Sign-ins that replay a revoked session (`AADSTS50133`) after remediation turn "still active" into "still trying".
- **Mail-flow and admin backdoors.** `mailflow.inbound_connector`, `mailflow.transport_rule` (blind copy, redirect, delete or SCL -1), `mailflow.auto_forward_enabled` (remote domain or outbound spam policy), `mailflow.power_automate_flow` (flows with the Outlook connector) and `identity.backdoor_admin` (an account created and given an admin role by the same actor within a day).
- **Defense evasion.** `evasion.audit_tampering` (unified audit ingestion off, mailbox auditing off or bypassed, retention cut) is always high and adds a limitation saying later silence is not innocence; `evasion.security_weakened` covers per-user MFA disabled, Conditional Access policies deleted and federation changed.
- **Remediation and containment** steps for every new finding: delete the rogue device, restore the user's MFA, remove the connector and the transport rule, delete the backdoor admin, turn auditing back on, block automatic forwarding, disable the flows.
- **Two new scenarios**, `device_registration` and `mailflow_backdoor`, in the generator and on both held-out scoreboards. The noisy tenant gains routine admin work (a new laptop, a payroll provider's connector, a user's new phone) that must stay low.
- Sign-in records keep the resource ID, and UAL records keep Power Automate connector names.

### Accuracy

On 100 held-out seeds per scenario: every victim caught, 99.9% finding precision, 99.9% of attacker IPs found, no innocent account flagged, with both new scenarios at 100% detection and 100% confirmed. The noisy scoreboard (seeds 2001-2050) holds with no innocent account flagged.

## [10.0.0] - 2026-12-13

v10 opens Case Zero up and earns trust: teams add their own checks without forking, the accuracy numbers now hold on messy tenants, every download can be traced to the commit that built it, and the report and letters work for more readers. The plan is in [docs/roadmap/v10-plan.md](docs/roadmap/v10-plan.md).

### Added

- **Your own checks, as data.** Custom checks are TOML files: match records by log, operation and field conditions, count them in a time window per account, IP or tenant, and write the summary with field placeholders. `triage --checks` runs them beside the built-in pack, findings are marked as custom and cite their records, and the report names the check files and their hash. Each check carries `expect` examples, and `case-zero checks test` fails when one doesn't hold. Loading a check never runs code, and regular expressions that can stall on hostile log text are refused. Three starter checks are in `responder/examples/checks`.
- **Noisy tenants.** `evaluate --noise` adds the benign mess of a real tenant: phones hopping between carrier addresses, a user on a privacy VPN, an executive abroad for a week, a shared mailbox and its delegate, a scripted scan-to-email account, and a helpdesk password reset followed by MFA re-registration. CI runs a noisy scoreboard next to the standard one, with the same thresholds.
- **Install it, trust it.** Each release adds a Python wheel, a Homebrew formula, winget manifests, a CycloneDX bill of materials and GitHub build provenance attestations for every binary. `case-zero version` prints the commit a release was built from and how to verify it. CI installs the wheel into a clean environment and runs the demo.
- **Letters in four languages.** `letters --lang fr|es|de` writes the partner and staff letters in French, Spanish or German, from hand-written templates, with dates in the reader's format.
- **An accessible report.** A skip link, a focusable main landmark, visible focus, reduced motion, header scopes on every table, and colours that meet WCAG AA contrast in light and dark, enforced by tests.

### Fixed

False alarms the noisy tenants exposed:

- A sign-in from a hosting or VPN network made entirely from the user's own registered device is now low severity rather than high, with the reason in the finding. A stolen session replayed from attacker infrastructure doesn't carry the victim's device ID.
- A mailbox permission granted from the granting account's usual network is low severity; from an unfamiliar network it stays medium.
- A phishing click counts as followed by a sign-in only when that sign-in comes from a network the user doesn't use and not from their registered device, so a phone moving to a new carrier address no longer confirms a benign visit.
- Okta System Log records now carry the registered device ID when present.

### Accuracy

On 100 held-out seeds per scenario: every victim caught, 99.8% finding precision, 99.9% of attacker IPs found, no innocent account flagged. On the same seeds with noise: every victim caught, 99.8% precision, no innocent account flagged.

## [9.0.0] - 2026-12-13

v9 makes Case Zero usable without a terminal and makes every case speed up the next. It stays offline, read-only and local. The plan is in [docs/roadmap/v9-plan.md](docs/roadmap/v9-plan.md).

### Added

- **`case-zero app`** starts a local web app on `127.0.0.1` with a per-run token: choose an evidence folder or ZIP, see the coverage check, run the triage, read the report, and download the containment pack, the letters and the custody bundle. No external resources, a strict Content Security Policy, size-limited uploads, and nothing listens on another interface.
- **Decisions that stick.** `case-zero decide` and the app's **Mark expected** button record who decided a finding is expected, why and until when, write the narrowest allowlist rule that covers it, and re-run the triage. The finding moves to the Suppressed section with the reason and the name. High-severity actions inside an account need `--force`. Allowlist rules can now expire.
- **Shared attacker infrastructure.** `case-zero intel export` writes the sign-in IPs, phishing hosts and URLs, senders, lookalike domains, kit user agents and OAuth app ids from confirmed cases, with no victim data. `triage --intel` flags matches and names the case each came from. Watch mode shares what one tenant confirmed with every other tenant on the same pass.
- **The workbench.** The report puts every cited record from every log on one timeline. Click any account, IP, network, session, app, host or message to pivot to everything else it touched, and export ticked rows as CSV. Still one offline file.

### Changed

- Detection accuracy is unchanged from v8: on 100 held-out seeds per scenario, every victim caught, 99.8% finding precision, 99.9% of attacker IPs found and no innocent account flagged.

## [8.0.1] - 2026-12-13

### Fixed

- The Windows `case-zero.exe` build failed to start in v8.0.0 because the detection pack fingerprint now also reads `click.py`, which the build didn't bundle. The release build includes it, and CI now builds and starts the single-file app on Windows for every change.

## [8.0.0] - 2026-12-13

v8 turns the answer into action. Case Zero still never changes a tenant or sends a message, but every step a person takes after the verdict is now prepared and checkable: reviewed containment scripts that do nothing until you say so, the phishing click that started it all and the other people who got the same email, a scheduled watch over many tenants that speaks up only when something gets worse, and drafted letters for partners, staff and the insurer. The plan is in [docs/roadmap/v8-plan.md](docs/roadmap/v8-plan.md).

### Added

- **`case-zero contain`** writes a containment pack per compromised account: a PowerShell script that is a dry run unless you pass `-Apply`, saves the account's current state to `before.json` first, and acts only on the exact rule, forwarding address, app consent and mailbox permission the case names, stopping if anything changed since triage. Tenant-wide steps and anything the logs can't pin down are manual checklist items. Google Workspace accounts get an Admin console checklist. CI parses every generated script with the PowerShell parser and runs it against stubs.
- **The click.** Browser history (Chromium `History`, Firefox `places.sqlite`, read from a copy) and web proxy or DNS logs join the evidence. `web.phishing_click` finds the sign-in page on a non-identity host, with a second sign of phishing, that an unfamiliar sign-in followed within six hours. The case (schema 1.3, new `clicks`) names the email that carried it and everyone else who received it, the first-access answer starts at the click, and the URL, host and sender land in the indicators and STIX bundle. On 100 held-out seeds per scenario, all 300 planted clicks were traced at 99.3% precision (2 extra findings in 1,500 cases), with no innocent account flagged.
- **`case-zero watch`** makes one scheduled pass over many tenants from drop folders or read-only Google Workspace and Okta collection, skips unchanged evidence, keeps each case, and alerts only on change for the worse: a newly compromised account, a new rule or forwarding in place, a new lookalike domain, a new click. Alerts go to `alerts.jsonl` and optionally to a webhook (JSON, Slack or Teams) that carries counts, not account names, unless you ask. `--schedule` prints the Task Scheduler and cron lines.
- **`case-zero letters`** drafts, and never sends, a warning to every outside recipient of the attacker's mail and every imitated partner, a notice for affected staff, and an incident summary for the insurer or counsel with evidence IDs beside each part. Plain text and unsent `.eml` drafts.
- Synthetic browser history and proxy logs for every scenario, with the lure email in the message trace for the adversary-in-the-middle ones. The published datasets still rebuild byte for byte.

### Changed

- The guide points to `contain` and `letters` once an account is affected.
- The detection pack fingerprint now covers the click scoring rules as well as the detections.

## [7.0.0] - 2026-12-13

v7 takes Case Zero past Microsoft-only tenants and past the mailbox to the money. It triages Google Workspace from the Reports API. It reads the Okta System Log when Okta is the identity provider in front of Microsoft 365. It lists who to call about payments and finds lookalike domains in the mail flow, even when no mailbox was taken. And it writes a signed chain-of-custody record an insurer or lawyer can check. The plan is in [docs/roadmap/v7-plan.md](docs/roadmap/v7-plan.md).

### Added

- **Google Workspace.** Case Zero reads Admin SDK Reports API activity (`login`, `user_accounts`, `token`, `admin`) as API JSON or GAM `report` CSV. Sign-in checks run on Google logins, and five new checks cover Google's own risk warnings, out-of-domain forwarding, Gmail-scoped app grants, app token use from unfamiliar infrastructure, and recovery or 2-step verification changes. Coverage, limitations, remediation and hunting queries follow the platform the evidence comes from. `collect --platform google` reads the same reports with an access token from `CASEZERO_GOOGLE_TOKEN`.
- New synthetic scenarios `gws_clean`, `gws_aitm` and `gws_oauth`, graded on held-out seeds with the rest.
- **Okta in front of Microsoft 365.** The Okta System Log (API JSON or the admin console CSV) joins the case as a sign-in source. Three checks: push fatigue followed by success, Okta's own risk and proxy flags, and a new factor or password change from an unfamiliar place. Okta-fronted accounts get "clear Okta sessions and reset factors" as their first remediation step, the MFA answer explains the federated path, and hunting adds System Log searches. `collect --platform okta --org <url>` reads the log with a token from `CASEZERO_OKTA_TOKEN`. New synthetic scenarios `okta_clean` and `okta_push`.

- **Money at risk.** A report section and `counterparties.csv` list the outside parties to call about payments: recipients of payment-themed mail from a compromised mailbox, partners impersonated by a lookalike domain, and the lookalike senders themselves, each with what to do. Lookalike domains (edit distance, homoglyphs, IDN confusables, TLD swaps, bolted-on words) are found in the message trace against your own domains and regular correspondents. `case.json` gains `money` (schema 1.2). The guide puts the call list first when there is one.
- New synthetic scenario `vendor_fraud`: an outside crew writes from a lookalike of a supplier's domain and a member of staff replies, with no account compromised. Synthetic message traces now include partners writing in, invoices included. The scoreboard reports how many planted lookalikes were found.

- **`case-zero bundle`** writes a chain-of-custody record (`custody.json`): evidence file hashes re-checked against `case.json` (and the ZIP's own hash), output hashes, tool and detection pack, case fingerprint, operator and time. `--sign-key` signs it with `ssh-keygen -Y sign`, and `--verify` re-hashes everything and checks the signature, exiting 1 on any change.

### Changed

- Checks that judge where an action came from (Google checks, the new-country check and the same-source chain behind *confirmed*) now ask whether the address was familiar *at the time*. An attacker who returns the next day from the same address no longer makes their first visit look routine. An address the user relies on for four or more days still counts as theirs.

## [6.0.0] - 2026-12-12

v6 takes Case Zero past what the log export can see and past one tenant at a time: it reads the mailbox configuration as it stands now to find footholds planted before the logs begin, sweeps a folder of tenants into one ranked portfolio, says what changed since the last run, turns the case into hunting queries for Defender XDR, Sentinel and Purview, and walks a non-specialist through the first hour. The plan is in [docs/roadmap/v6-plan.md](docs/roadmap/v6-plan.md).

### Added

- **`case-zero guide`** walks a non-specialist through the first hour: where the evidence is (or `demo`), what it covers in plain words and whether to carry on past a gap, the verdict, the report, and the next three steps with their commands. `--yes` answers every question with the default.
- **Footholds older than the logs.** Case Zero reads the mailbox configuration as it stands now: `Get-InboxRule` and `Get-Mailbox` exports, Extractor-Suite's `Get-MailboxRules` and `Get-MailboxRulesGraph`, and Graph `messageRules`. Two new checks, *inbox rule still in place* and *mailbox forwarding still in place*, flag rules that forward outside the tenant, hide or delete mail, or target payment keywords, and external mailbox forwarding. When the creation is in the logs, the finding only confirms the rule is still active. When it isn't, the finding is high and the report says the foothold is older than the evidence.
- **What changed since the last run.** `triage --previous case.json` adds a *Since last run* section and `case.json` → `since_last_run`. `case-zero diff old.json new.json` prints the same comparison as Markdown for a ticket (or `--json`) and exits 1 when things got worse: new accounts at risk, worse verdicts or new findings.
- **Hunt past the export.** A *Hunt past the export* report section and `hunting.md` with queries built from the case's indicators: Defender XDR advanced hunting, Sentinel and Purview (`Search-UnifiedAuditLog`, `Get-InboxRule`). They cover attacker IPs, the kit's user agent, rule names and forwarding addresses, compromised senders and OAuth app IDs. Values are validated (IPs must parse, nothing else may hold control characters) and quoted as KQL verbatim strings or PowerShell single-quoted strings.
- **`case-zero sweep <folder>`** triages one evidence folder or ZIP per tenant in parallel processes and writes a portfolio page ranked by urgency, with accounts at risk, footholds, people to warn, coverage gaps and a link to each tenant's full report, plus `portfolio.csv` and `portfolio.json`. It exits 1 when any tenant needs action. A failed export is listed and never stops the sweep.
- `case-zero collect` also reads every mailbox's inbox rules from Graph (read-only, `MailboxSettings.Read`), with the target folder's name. Mailboxes it can't open are counted and skipped.
- `verify` treats a fresh configuration export as direct proof: a rule or forwarding still configured fails the check, and one that's gone passes.
- Coverage reports whether mailbox configuration was supplied.
- New synthetic scenario `dormant_rule`: a forwarding rule planted before the log window, with nothing else in the logs. `generate --snapshot` writes configuration exports for any scenario, the demo includes them, and the held-out scoreboard now runs with message trace and configuration present. The published datasets are unchanged.

## [5.0.0] - 2026-12-12

v5 makes Case Zero fit for a real engagement: check the export before you trust it, answer what the attacker read and who got their mail, handle a full month from a 1,000-seat tenant, and work the report interactively. The plan is in [docs/roadmap/v5-plan.md](docs/roadmap/v5-plan.md).

### Added

- **`case-zero doctor`** checks an export before triage. It shows each log source's time span, record count and gaps over three days, flags missing fields (`MailItemsAccessed`, sent mail, sign-in ASN and protocol), and names the checks each gap disables. It exits 1 when a log source is missing.
- **Coverage in every report and case.** The report has a new "What the evidence covers" section, and `case.json` has a `coverage` object (schema 1.1). When an attacker's activity starts within a day of the first record of a source, or sits next to a gap, the limitations say so.
- **What did they read?** A new first-hour answer per account, built from `MailItemsAccessed`. Bind records become an exact list of messages (InternetMessageId, folder, size, first read, IP and client), and Sync records become folders downloaded whole. Throttled auditing is called out, because Exchange stops logging reads for a day once it throttles. The report lists the messages, the executive summary counts them, and `exposure.csv` hands the list to counsel for the breach-notification review.
- **Who received the fraud mail?** Case Zero reads Exchange Online message trace exports: `Get-MessageTraceV2` or `Get-MessageTrace` through `Export-Csv`, the admin center download, and the historical search CSV. It joins each attacker `Send` to its traced message, by InternetMessageId or by sender, subject and time. Each traced message is taken once, so three identical fraud emails map to three messages. The report gets a **People to warn** section, with internal and external recipients and delivery status, and `notify.csv` carries the same list. Colleagues who received internal phishing join the blast radius as *phished*. Without a trace, the report says how to get one.
- The held-out scoreboard now also reports **attacker IPs found**: the share of the attacker's true IPs that make it into the case's indicators. CI requires at least 95%.
- `generate --message-trace` (and `message_trace=True`) writes a matching trace for any synthetic tenant: normal mail, fraud to customers, internal phishing and inbound noise.
- **Tenant-sized exports.** JSON array exports now stream one record at a time, so the 512 MB cap on a single JSON file is gone (files can be up to 2 GB, like the other formats). Repeated values (users, IPs, agents, apps) are stored once, which roughly halves memory per event.
- **`case-zero bench`** builds a synthetic month for a tenant of any size (1,000 mailboxes by default), triages it, and reports time, throughput, peak memory and whether the verdict still lands on the victim alone. On one core, a 1,000-mailbox month (1.23 million records, 850 MB of exports) triages in about 90 seconds at 1.7 GB peak memory, with the correct verdict. CI runs a 150-mailbox month on every change and fails if throughput, memory or the verdict regresses.
- **Interactive report.** A sticky bar links every section and holds a search box (press `/`) that filters the attack timeline and the evidence appendix by IP, rule name, subject, user agent or account. A new **Attack timeline** merges every affected account's steps in order, with filters for account, phase, severity and log. Filters live in the URL, so a filtered view can be shared, and every step and record has a deep link that opens it. Dark mode follows the OS and can be switched by hand. It all still works offline in one HTML file with no external scripts, and printing drops the controls.
- **ZIP evidence.** `triage`, `verify`, `ingest` and `doctor` read a `.zip` directly. Extraction refuses paths that escape the archive, skips symlinks, and caps entry count, total size and compression ratio.

## [4.0.0] - 2026-12-12

v4 closes the gaps found in v3: tuning for known-good activity, current tradecraft, the blast radius across accounts, proof that the cleanup worked, hand-off to other tools, and an honest held-out evaluation. The plan is in [docs/roadmap/v4-plan.md](docs/roadmap/v4-plan.md).

### Added

- `--allow allow.toml` tuning for known networks, planned travel and sanctioned automation. Suppressed findings stay visible in their own report section, with the rule and reason that matched.
- Five detections for current tradecraft: device code phishing, password spray followed by a success, credentials or owners added to an app, admin role and Conditional Access or tenant security changes, and anonymous or external sharing links. The pack now has 19 checks.
- Three synthetic scenarios to match (`device_code`, `spray`, `app_persistence`), with benign look-alikes for each. They're graded on 20 seeds like the original three. The published `bec-synth-v1` dataset is unchanged.
- **Blast radius.** After the per-account verdicts, Case Zero pivots on every IP and OAuth app confirmed on a compromised account. It confirms other accounts that used them, lists accounts that were only targeted, and lists the attacker's sent mail with the message trace command to find recipients. This shows up as a new report section and as `case.json` → `blast_radius`.
- **`case-zero verify case.json <new evidence>`** checks a closed case against logs exported after remediation. It confirms that sessions were revoked and the password was reset after the last attacker activity, that every persistence item was removed, and that no attacker IP or app has been seen since. It also re-triages the new logs for anything new. Each check passes, fails or is unknown, with evidence. It writes `verify.html` and `verify.json`, and the exit code is 0 only when everything passes.
- `casezero.synth.followup` generates post-incident logs with a full, partial or no cleanup, so the verifier is graded on every attack scenario.
- `aitm_spread` scenario: AiTM on one account, internal phishing, then a second account taken over behind a residential proxy that only the pivot ties to the first.
- **Exports for the rest of the response.** Every triage also writes `timeline.csv` (Timesketch's CSV import format, one row per cited record with its provenance), `indicators.csv` and `indicators.stix.json` (STIX 2.1 indicators for attacker IPs and forwarding addresses). All three are deterministic and guarded against spreadsheet formula injection.
- **Executive summary** at the top of the report: dates, accounts compromised or suspected, what the attacker did, footholds left behind, and the open actions. It prints on its own page for the owner, the insurer or counsel.
- **Held-out evaluation.** `case-zero generate --randomize` (and `casezero.synth.variants`) redraws the attacker's infrastructure, user agent, timing and inbox rule names per seed. A third of the draws are residential proxies, and some use a real browser user agent. `case-zero evaluate` grades the pack on those seeds per scenario and per detection, with thresholds that CI enforces on 100 seeds per scenario.
- **`bec-synth-v2`**: 24 cases covering all eight scenarios with randomized attackers, plus the scoreboard in its datasheet. v1 is unchanged.
- Sign-in parsing keeps `authenticationProtocol` and `originalTransferMethod`.
- `case.json` carries `schema_version` and is described by a JSON Schema in `docs/schema/`.

### Fixed

- A per-user baseline counted any value seen on two calendar days as normal. An attacker session that crossed midnight UTC therefore taught the baseline that the attacker's IP was normal for the victim. The days must now span at least 24 hours. On held-out seeds this lifts attacker-IP recall for `aitm_spread` from 99.5% to 100%.
- An AiTM sign-in through a residential proxy stayed at *likely*, even when an inbox rule was then created from the same never-seen address. The verdict now confirms on a same-source chain. The held-out scoreboard found this gap.

- Clearing forwarding (`Set-Mailbox -ForwardingSmtpAddress $null`) was reported as forwarding to an external address.

- An IP with an AS number but no network name is labelled `AS64510`, not `AS (AS64510)`.

## [3.0.0] - 2026-12-12

Case Zero is rebuilt from the ground up as an offline first responder for Microsoft 365 business email compromise. The v2 SOC simulator is archived under [`docs/v2`](docs/v2/README.md) and in the commit history.

### Added

- **Ingestion with provenance.** Reads Unified Audit Log exports (Purview CSV and Microsoft-Extractor-Suite JSON), Entra sign-in logs (Graph JSON and the portal CSV) and Entra audit logs. Every event keeps its file, line or index and the SHA-256 of the original record, and inputs are hashed and de-duplicated.
- **Offline enrichment and per-user baselines.** IP context from the tenant's own sign-ins, an optional iptoasn database and analyst overrides. Baselines learn each user's normal countries, networks, devices and clients.
- **Detection pack of 14 checks** covering unfamiliar infrastructure, scripted clients, MFA fatigue, new countries, legacy auth, inbox rules, external forwarding, mailbox permissions, new MFA methods, OAuth consent, bulk mail and file access, mail sent from unfamiliar sources, and Windows endpoint alerts.
- **Verdicts and first-hour answers.** Each account gets confirmed, likely, possible or no evidence, plus plain answers to: was it compromised, how did they get in, how did they get past MFA, what did they set up to stay in, what did they touch, are they still there.
- **Self-contained HTML incident report** with an attack timeline, baseline comparison, remediation checklist with PowerShell and Graph commands, an evidence appendix and a reproducible case fingerprint.
- **`case-zero collect`**: read-only collection straight from Microsoft Graph with device-code sign-in.
- **Windows endpoint triage** from Hayabusa JSONL timelines.
- **`bec-synth-v1`**: an open (CC0) synthetic dataset of 12 labelled cases, verified byte for byte in CI.
- **Single-file downloads**: `case-zero.exe` for Windows and `case-zero.pyz` for any Python 3.12+, with SHA-256 checksums.

### Removed

- The v2 FastAPI, Next.js and PostgreSQL SOC simulator is no longer the product. Its code stays in the repository for reference.
