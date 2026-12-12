# Case Zero v5 plan: from verdict to answers people act on

v4 answers *was this mailbox compromised, who else was hit, and is the attacker gone?* A real BEC case doesn't end there. Within a day, the business owner, the insurer and often a lawyer ask three more questions:

* **What did the attacker read?** This decides whether there is a privacy breach to notify.
* **Who received the fraud mail?** Those people have to be warned before they pay a fake invoice.
* **Can I trust this answer for my data?** Is the export complete, does it cover the attack window, and does the tool read my format?

v5 answers all three, and makes the tool work on real exports the first time, at real tenant sizes.

## Where v4 is weak

| # | Weakness | Why it matters |
|---|---|---|
| W1 | **Silent about its own blind spots.** The report says which log sources are missing, but not whether each source covers the attack window or has gaps. It also doesn't say which checks were skipped as a result. A 7-day export of a 30-day incident reads like an all-clear. | A false all-clear is the worst outcome a first responder can give. |
| W2 | **"18 mailbox reads" is not an answer.** `MailItemsAccessed` says exactly which messages (Bind) or folders (Sync) the attacker opened. v4 only counts them. | Breach notification under GDPR, HIPAA or state law depends on *what* was read. Today the responder has to work that out in Excel. |
| W3 | **The fraud recipients stay unknown.** v4 lists the attacker's sent mail and prints a message trace command, but it can't read the trace output. | Warning recipients is the most time-critical step in a BEC case. |
| W4 | **Evidence must be unzipped by hand.** Extractor-Suite and Purview hand over ZIP files, which v4 can't open. Responders have to unpack and arrange folders themselves. | Every manual step before the first answer costs adoption. |
| W5 | **Large exports are slow or refused.** JSON arrays are loaded whole and capped at 512 MB. Nothing measures speed on a 1,000-seat tenant. | A tool that falls over on the real export doesn't get a second try. |
| W6 | **The report is static.** On a 300-event timeline you can't filter by account, phase or severity, or search for an IP. | Analysts live in the timeline. |

## v5 milestones

Each milestone is one pull request with tests. Nothing merges unless CI, the grading suite and the held-out scoreboard all pass.

### M1. Evidence doctor (W1, W4)

* `case-zero doctor <evidence>` and a **Coverage** section at the top of every report. It shows, for each log source, the time span, record count and gaps longer than 24 hours, plus key fields that are present or absent: `MailItemsAccessed`, `authenticationProtocol`, the sign-in IP and ASN. For each missing piece it lists which detections it disables.
* The verdict text is qualified when an attacker's activity window falls outside a source's coverage.
* ZIP input: `triage evidence.zip` reads the archive directly. Limits on entry count, total size and compression ratio stop zip bombs, and paths are refused if they escape the archive.

### M2. What did they read? (W2)

* Per account: Bind accesses become an exact list of messages (InternetMessageId, folder, time, client, IP). Sync accesses become whole folders downloaded, which must be assumed to be fully exposed. Throttled records (`IsThrottled`) are flagged, because once Exchange throttles auditing, the record understates access.
* A new first-hour answer, *What did they read?*, plus `exposure.csv` for counsel and a report section listing folders and message counts.

### M3. Who received the fraud mail? (W3)

* Read Exchange Online message trace exports, from both `Get-MessageTraceV2` and the historical search CSV.
* Match the attacker's sent mail by InternetMessageId, or by sender, subject and time when the ID is missing. List every recipient, split into internal and external, with delivery status.
* `notify.csv` and a report section, **People to warn**. Internal recipients feed the blast-radius pivot, so a colleague who received AiTM phishing and later signed in from attacker infrastructure is linked.
* The synthetic generator writes a matching message trace for every scenario.

### M4. Real tenant sizes (W5)

* Streaming JSON-array reader: no whole-file load, so the 512 MB cap goes away.
* `case-zero bench` generates a 1,000-seat, 30-day tenant (about 1.2 million records; measured: about 90 s and 1.7 GB on one core, correct verdict) and times ingest and triage. CI runs a smaller size and fails on regressions.
* Target: the 2-million-record tenant in under two minutes and under 2 GB of RAM on a laptop.

### M5. An interactive report (W6)

* Timeline filters for account, phase, severity and source, plus free-text search for an IP, rule name or subject. All of it works offline in the single HTML file, with no external scripts.
* Sticky navigation, a dark mode that respects the OS setting, deep links to any record, and a printable view.

## Out of scope for v5

* A web service or a multi-user UI. The single report file stays the product.
* Automatic remediation. Case Zero stays read-only.
* An LLM narrative. Every sentence stays traceable to a record.

## After v5

v6 and later will each get their own plan, written once the previous version has shipped. Candidate themes: other identity platforms (Google Workspace, Okta), a case diff between two triages, and a guided mode for non-specialists.
